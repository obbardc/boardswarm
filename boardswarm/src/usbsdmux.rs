//! Support for the Linux Automation USB-SD-Mux
//!
//! The USB-SD-Mux switches a micro SD card between a device under test and the
//! host. The mux is controlled by a GPIO expander behind the auxiliary I2C bus
//! of its Microchip USB2642 card reader, which is reached using vendor specific
//! SCSI commands over the scsi generic (`/dev/sg*`) interface. The protocol is
//! ported from the `usbsdmux` python tool by Pengutronix/Linux Automation.
//!
//! Each mux is exposed as a volume, giving access to the card while it is
//! switched to the host, and as an actuator to select the mux mode.

use std::{
    collections::HashMap,
    fs::OpenOptions,
    io::SeekFrom,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio_stream::StreamExt;
use tracing::{debug, info, instrument, warn};

use crate::{
    ActuatorError, Server, Volume, VolumeError, VolumeTarget, VolumeTargetInfo,
    registry::{self, Properties},
    udev::{Device, DeviceEvent, DeviceRegistrations, PreRegistration},
};

pub const PROVIDER: &str = "usbsdmux";

const TARGET: &str = "sdcard";

/// Time to wait for the card to show up as a block device after switching to host
const BLOCK_DEVICE_TIMEOUT: Duration = Duration::from_secs(20);
const BLOCK_DEVICE_INTERVAL: Duration = Duration::from_millis(500);

/// Time for the card supply to discharge after disconnecting it
const DISCONNECT_SETTLE: Duration = Duration::from_secs(1);

mod sg {
    //! Minimal SCSI generic (SG_IO) support, see <scsi/sg.h>
    use std::{
        ffi::{c_int, c_uchar, c_uint, c_ushort, c_void},
        io,
        os::fd::RawFd,
    };

    const SG_IO: u32 = 0x2285;
    pub const SG_DXFER_TO_DEV: c_int = -2;
    pub const SG_DXFER_FROM_DEV: c_int = -3;

    const SENSE_LEN: usize = 64;
    const TIMEOUT_MS: c_uint = 3000;

    /// Mirror of the kernel's `sg_io_hdr_t`
    #[repr(C)]
    struct SgIoHdr {
        interface_id: c_int,
        dxfer_direction: c_int,
        cmd_len: c_uchar,
        mx_sb_len: c_uchar,
        iovec_count: c_ushort,
        dxfer_len: c_uint,
        dxferp: *mut c_void,
        cmdp: *const c_uchar,
        sbp: *mut c_uchar,
        timeout: c_uint,
        flags: c_uint,
        pack_id: c_int,
        usr_ptr: *mut c_void,
        status: c_uchar,
        masked_status: c_uchar,
        msg_status: c_uchar,
        sb_len_wr: c_uchar,
        host_status: c_ushort,
        driver_status: c_ushort,
        resid: c_int,
        duration: c_uint,
        info: c_uint,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(std::mem::size_of::<SgIoHdr>() == 88);
    #[cfg(target_pointer_width = "32")]
    const _: () = assert!(std::mem::size_of::<SgIoHdr>() == 64);

    /// Issue a SCSI command with a data phase in the given direction
    pub fn io(fd: RawFd, cmd: &[u8], direction: c_int, data: &mut [u8]) -> io::Result<()> {
        let mut sense = [0u8; SENSE_LEN];
        let mut hdr = SgIoHdr {
            interface_id: b'S' as c_int,
            dxfer_direction: direction,
            cmd_len: cmd.len() as c_uchar,
            mx_sb_len: SENSE_LEN as c_uchar,
            iovec_count: 0,
            dxfer_len: data.len() as c_uint,
            dxferp: data.as_mut_ptr().cast(),
            cmdp: cmd.as_ptr(),
            sbp: sense.as_mut_ptr(),
            timeout: TIMEOUT_MS,
            flags: 0,
            pack_id: 0,
            usr_ptr: std::ptr::null_mut(),
            status: 0,
            masked_status: 0,
            msg_status: 0,
            sb_len_wr: 0,
            host_status: 0,
            driver_status: 0,
            resid: 0,
            duration: 0,
            info: 0,
        };
        // SAFETY: hdr points to valid command, sense and data buffers which outlive the
        // synchronous ioctl call
        let ret = unsafe { libc::ioctl(fd, SG_IO as _, &mut hdr as *mut SgIoHdr) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        if hdr.status != 0 || hdr.host_status != 0 || hdr.driver_status != 0 {
            return Err(io::Error::other(format!(
                "SCSI command failed: status {:#x}, host status {:#x}, driver status {:#x}",
                hdr.status, hdr.host_status, hdr.driver_status
            )));
        }
        Ok(())
    }
}

mod usb2642 {
    //! I2C passthrough of the Microchip USB2642 via vendor specific SCSI commands
    //! (see Microchip "I2C over USB" user guide)
    use std::{fs::File, io, os::fd::AsRawFd};

    use super::sg;

    const SCSI_OPCODE: u8 = 0xcf;
    const I2C_WRITE: u8 = 0x23;
    const I2C_WRITE_READ: u8 = 0x22;
    const MAX_DATA: usize = 512;
    const MAX_WRITE_READ_PAYLOAD: usize = 9;

    /// Write `data` to the I2C device at 7-bit address `addr`
    pub fn write(sg: &File, addr: u8, data: &[u8]) -> io::Result<()> {
        if data.len() > MAX_DATA {
            return Err(io::Error::other("I2C write too long"));
        }
        let mut cmd = [0u8; 16];
        cmd[0] = SCSI_OPCODE;
        cmd[1] = I2C_WRITE;
        cmd[2] = addr << 1;
        cmd[4] = (data.len() >> 8) as u8;
        cmd[5] = data.len() as u8;
        let mut buf = [0u8; MAX_DATA];
        buf[..data.len()].copy_from_slice(data);
        sg::io(sg.as_raw_fd(), &cmd, sg::SG_DXFER_TO_DEV, &mut buf)
    }

    /// Write `data` to the I2C device at 7-bit address `addr`, then read `read.len()`
    /// bytes back with a repeated start
    pub fn write_read(sg: &File, addr: u8, data: &[u8], read: &mut [u8]) -> io::Result<()> {
        if data.len() > MAX_WRITE_READ_PAYLOAD || read.len() > MAX_DATA {
            return Err(io::Error::other("I2C write-read too long"));
        }
        let mut cmd = [0u8; 16];
        cmd[0] = SCSI_OPCODE;
        cmd[1] = I2C_WRITE_READ;
        cmd[2] = addr << 1;
        cmd[3] = (addr << 1) | 1;
        cmd[4] = (read.len() >> 8) as u8;
        cmd[5] = read.len() as u8;
        cmd[6] = data.len() as u8;
        cmd[7..7 + data.len()].copy_from_slice(data);
        let mut buf = [0u8; MAX_DATA];
        sg::io(sg.as_raw_fd(), &cmd, sg::SG_DXFER_FROM_DEV, &mut buf)?;
        read.copy_from_slice(&buf[..read.len()]);
        Ok(())
    }
}

const REG_INPUT: u8 = 0x00;
const REG_OUTPUT: u8 = 0x01;
const REG_CONFIG: u8 = 0x03;

/// Hardware revision of the mux, determined from the SCSI model
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Model {
    /// Classic USB-SD-Mux using a PCA9536 GPIO expander
    Classic,
    /// USB-SD-Mux Fast using a TCA6408 GPIO expander
    Fast,
}

impl Model {
    fn from_scsi_model(model: &str) -> Option<Self> {
        match model.trim() {
            "sdmux HS-SD/MMC" => Some(Model::Classic),
            "sdFST HS-SD/MMC" => Some(Model::Fast),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Model::Classic => "classic",
            Model::Fast => "fast",
        }
    }

    fn pins(self) -> Pins {
        match self {
            Model::Classic => Pins {
                addr: 0x41,
                dat_disable: 1 << 0,
                pwr_disable: 1 << 1,
                select_dut: 1 << 2,
                card_removed: 1 << 3,
            },
            Model::Fast => Pins {
                addr: 0x20,
                select_dut: 1 << 0,
                pwr_disable: 1 << 1,
                dat_disable: 1 << 2,
                card_removed: 1 << 3,
            },
        }
    }
}

/// GPIO expander address and the pins controlling the mux
struct Pins {
    addr: u8,
    dat_disable: u8,
    pwr_disable: u8,
    select_dut: u8,
    card_removed: u8,
}

impl Pins {
    fn mask(&self) -> u8 {
        self.dat_disable | self.pwr_disable | self.select_dut | self.card_removed
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Off,
    Dut,
    Host,
}

impl std::str::FromStr for Mode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "off" => Ok(Mode::Off),
            "dut" => Ok(Mode::Dut),
            "host" => Ok(Mode::Host),
            _ => Err(format!("Unknown mode {s:?}, expected off, dut or host")),
        }
    }
}

/// Blocking access to the mux control interface
#[derive(Debug)]
struct Mux {
    sg: PathBuf,
    model: Model,
}

impl Mux {
    fn open(&self) -> std::io::Result<std::fs::File> {
        OpenOptions::new().read(true).write(true).open(&self.sg)
    }

    fn read_register(&self, sg: &std::fs::File, reg: u8) -> std::io::Result<u8> {
        let mut val = [0u8];
        usb2642::write_read(sg, self.model.pins().addr, &[reg], &mut val)?;
        Ok(val[0])
    }

    fn write_register(&self, sg: &std::fs::File, reg: u8, val: u8) -> std::io::Result<()> {
        usb2642::write(sg, self.model.pins().addr, &[reg, val])
    }

    /// Update the mux control output pins
    fn output(&self, sg: &std::fs::File, values: u8) -> std::io::Result<()> {
        match self.model {
            Model::Classic => self.write_register(sg, REG_OUTPUT, values),
            Model::Fast => {
                let mask = self.model.pins().mask();
                let val = self.read_register(sg, REG_OUTPUT)?;
                self.write_register(sg, REG_OUTPUT, (val & !mask) | (values & mask))
            }
        }
    }

    /// Configure the mux control pins as outputs
    fn set_outputs(&self, sg: &std::fs::File, pins: u8) -> std::io::Result<()> {
        let config = self.read_register(sg, REG_CONFIG)?;
        self.write_register(sg, REG_CONFIG, config & !pins)
    }

    /// Bring a freshly powered up mux into a defined state; The fast mux starts with all pins
    /// configured as inputs
    fn init(&self) -> std::io::Result<()> {
        if self.model == Model::Fast {
            let sg = self.open()?;
            if self.read_register(&sg, REG_CONFIG)? == 0xff {
                let p = self.model.pins();
                self.output(&sg, p.select_dut | p.card_removed)?;
                // Mux pins plus the two user GPIOs (gpio4/gpio5)
                self.set_outputs(&sg, 0x3f)?;
            }
        }
        Ok(())
    }

    fn mode(&self) -> std::io::Result<Mode> {
        let sg = self.open()?;
        let p = self.model.pins();
        let val = self.read_register(&sg, REG_INPUT)?;
        Ok(if val & p.pwr_disable != 0 {
            Mode::Off
        } else if val & p.select_dut != 0 {
            Mode::Dut
        } else {
            Mode::Host
        })
    }

    fn disconnect(&self, sg: &std::fs::File) -> std::io::Result<()> {
        let p = self.model.pins();
        self.output(sg, p.dat_disable | p.pwr_disable | p.card_removed)?;
        if self.model == Model::Classic {
            self.set_outputs(sg, p.mask())?;
        }
        std::thread::sleep(DISCONNECT_SETTLE);
        Ok(())
    }

    fn set_mode(&self, mode: Mode) -> std::io::Result<()> {
        let sg = self.open()?;
        let p = self.model.pins();
        self.disconnect(&sg)?;
        match mode {
            Mode::Off => (),
            Mode::Dut => {
                self.output(
                    &sg,
                    p.dat_disable | p.pwr_disable | p.select_dut | p.card_removed,
                )?;
                self.output(&sg, p.select_dut | p.card_removed)?;
            }
            Mode::Host => self.output(&sg, 0)?,
        }
        Ok(())
    }
}

/// Mux shared between the volume and actuator; operations are serialised by the mutex
#[derive(Clone, Debug)]
struct SharedMux(Arc<Mutex<Mux>>);

impl SharedMux {
    async fn run<T, F>(&self, f: F) -> std::io::Result<T>
    where
        F: FnOnce(&Mux) -> std::io::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let mux = self.0.clone();
        tokio::task::spawn_blocking(move || f(&mux.lock().unwrap()))
            .await
            .map_err(std::io::Error::other)?
    }

    async fn mode(&self) -> std::io::Result<Mode> {
        self.run(|m| m.mode()).await
    }

    async fn set_mode(&self, mode: Mode) -> std::io::Result<()> {
        self.run(move |m| m.set_mode(mode)).await
    }
}

#[derive(Deserialize, Debug, Default)]
struct UsbSdMuxParameters {
    #[serde(rename = "match", default)]
    match_: HashMap<String, String>,
}

#[instrument(skip(server, parameters))]
pub async fn start_provider(name: String, parameters: Option<serde_yaml::Value>, server: Server) {
    let registrations = DeviceRegistrations::new(server);
    let provider_properties = &[
        (registry::PROVIDER_NAME, name.as_str()),
        (registry::PROVIDER, PROVIDER),
    ];
    let parameters: UsbSdMuxParameters = if let Some(parameters) = parameters {
        serde_yaml::from_value(parameters).unwrap()
    } else {
        Default::default()
    };
    let mut devices = crate::udev::DeviceStream::new("scsi_generic").unwrap();
    while let Some(d) = devices.next().await {
        match d {
            DeviceEvent::Add { device, seqnum } => {
                let Some(model) = std::fs::read_to_string(device.syspath().join("device/model"))
                    .ok()
                    .and_then(|m| Model::from_scsi_model(&m))
                else {
                    continue;
                };
                let Some(sg) = device.devnode().map(Path::to_path_buf) else {
                    continue;
                };
                let Some(serial) = usb_serial(&device) else {
                    warn!(
                        "Ignoring USB-SD-Mux without serial: {}",
                        device.syspath().display()
                    );
                    continue;
                };

                let mut properties = device.properties(format!("usbsdmux.{serial}"));
                if !properties.matches(&parameters.match_) {
                    debug!(
                        "Ignoring device {} - {:?}",
                        device.syspath().display(),
                        properties,
                    );
                    continue;
                }
                properties.extend(provider_properties);
                properties.insert("usbsdmux.model", model.as_str());

                let prereg = registrations.pre_register(&device, seqnum);
                let block = device.syspath().join("device/block");
                tokio::spawn(async move {
                    if let Err(e) = setup_mux(prereg, sg, block, model, properties).await {
                        warn!("Failed to setup USB-SD-Mux: {e}");
                    }
                });
            }
            DeviceEvent::Remove(device) => registrations.remove(&device),
        }
    }
}

/// Serial of the USB device the scsi generic device belongs to
fn usb_serial(device: &Device) -> Option<String> {
    let mut parent = device.parent();
    while let Some(p) = parent {
        if p.is_usb_device() {
            return p.property("ID_SERIAL_SHORT").map(String::from);
        }
        parent = p.parent();
    }
    None
}

#[instrument(skip(r, properties))]
async fn setup_mux(
    r: PreRegistration,
    sg: PathBuf,
    block: PathBuf,
    model: Model,
    properties: Properties,
) -> anyhow::Result<()> {
    let mux = SharedMux(Arc::new(Mutex::new(Mux { sg, model })));
    mux.run(|m| m.init()).await?;
    info!(
        "Found USB-SD-Mux {} ({})",
        properties.name(),
        model.as_str()
    );
    let volume = UsbSdMuxVolume::new(mux.clone(), block);
    let actuator = UsbSdMuxActuator { mux };
    r.register_batch(|r| {
        r.register_volume(properties.clone(), volume);
        r.register_actuator(properties, actuator);
    });
    Ok(())
}

#[derive(Debug)]
struct UsbSdMuxActuator {
    mux: SharedMux,
}

#[async_trait::async_trait]
impl crate::Actuator for UsbSdMuxActuator {
    async fn set_mode(
        &self,
        parameters: Box<dyn erased_serde::Deserializer<'static> + Send>,
    ) -> Result<(), ActuatorError> {
        #[derive(Deserialize)]
        struct ModeParameters {
            mode: String,
        }
        let mode: Mode = ModeParameters::deserialize(parameters)
            .map_err(|e| e.to_string())
            .and_then(|p| p.mode.parse())
            .map_err(|e| {
                warn!("Invalid actuator parameters: {e}");
                ActuatorError()
            })?;
        self.mux.set_mode(mode).await.map_err(|e| {
            warn!("Failed to switch mux to {mode:?}: {e}");
            ActuatorError()
        })
    }
}

#[derive(Debug)]
struct UsbSdMuxVolume {
    mux: SharedMux,
    /// sysfs directory holding the block device of the card reader
    block: PathBuf,
    targets: [VolumeTargetInfo; 1],
}

impl UsbSdMuxVolume {
    fn new(mux: SharedMux, block: PathBuf) -> Self {
        let target = VolumeTargetInfo {
            name: TARGET.to_string(),
            readable: true,
            writable: true,
            seekable: true,
            size: None,
            blocksize: None,
        };
        Self {
            mux,
            block,
            targets: [target],
        }
    }

    /// Wait for the card to be available as a block device, returning the device node and its
    /// size in bytes
    async fn wait_card(&self) -> Result<(tokio::fs::File, u64), VolumeError> {
        let deadline = tokio::time::Instant::now() + BLOCK_DEVICE_TIMEOUT;
        let mut last_error = None;
        while tokio::time::Instant::now() < deadline {
            match self.try_open_card().await {
                Ok(Some(card)) => return Ok(card),
                Ok(None) => (),
                Err(e) => {
                    debug!("Card not ready yet: {e}");
                    last_error = Some(e);
                }
            }
            tokio::time::sleep(BLOCK_DEVICE_INTERVAL).await;
        }
        Err(VolumeError::Failure(match last_error {
            Some(e) => format!("Timeout waiting for the SD card block device: {e}"),
            None => "Timeout waiting for the SD card block device".to_string(),
        }))
    }

    async fn try_open_card(&self) -> std::io::Result<Option<(tokio::fs::File, u64)>> {
        let mut entries = tokio::fs::read_dir(&self.block).await?;
        let Some(entry) = entries.next_entry().await? else {
            return Ok(None);
        };
        let name = entry.file_name();
        let devnode = Path::new("/dev").join(&name);
        // Opening the device also makes the kernel check for a media change
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_EXCL)
            .open(&devnode)?;
        let sectors: u64 = tokio::fs::read_to_string(entry.path().join("size"))
            .await?
            .trim()
            .parse()
            .map_err(std::io::Error::other)?;
        if sectors == 0 {
            return Ok(None);
        }
        debug!(
            "Opened {} (fd {}), {} sectors",
            devnode.display(),
            file.as_raw_fd(),
            sectors
        );
        Ok(Some((tokio::fs::File::from_std(file), sectors * 512)))
    }
}

#[async_trait::async_trait]
impl Volume for UsbSdMuxVolume {
    fn targets(&self) -> (&[VolumeTargetInfo], bool) {
        (&self.targets, true)
    }

    async fn open(
        &self,
        target: &str,
        _length: Option<u64>,
    ) -> Result<(VolumeTargetInfo, Box<dyn VolumeTarget>), VolumeError> {
        if target != TARGET {
            return Err(VolumeError::UnknownTargetRequested);
        }
        let mode = self.mux.mode().await?;
        if mode != Mode::Host {
            info!("Switching mux to host");
            self.mux.set_mode(Mode::Host).await?;
        }
        let (file, size) = self.wait_card().await?;
        let mut info = self.targets[0].clone();
        info.size = Some(size);
        Ok((info, Box::new(UsbSdMuxTarget { file })))
    }

    async fn commit(&self) -> Result<(), VolumeError> {
        info!("Switching mux to DUT");
        self.mux.set_mode(Mode::Dut).await?;
        Ok(())
    }
}

struct UsbSdMuxTarget {
    file: tokio::fs::File,
}

impl std::fmt::Debug for UsbSdMuxTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsbSdMuxTarget").finish_non_exhaustive()
    }
}

impl UsbSdMuxTarget {
    async fn do_read(&mut self, length: u64, offset: u64) -> std::io::Result<Bytes> {
        self.file.seek(SeekFrom::Start(offset)).await?;
        let mut data = BytesMut::zeroed(length as usize);
        let mut read = 0;
        while read < data.len() {
            let r = self.file.read(&mut data[read..]).await?;
            if r == 0 {
                break;
            }
            read += r;
        }
        data.truncate(read);
        Ok(data.freeze())
    }

    async fn do_write(&mut self, data: Bytes, offset: u64) -> std::io::Result<u64> {
        self.file.seek(SeekFrom::Start(offset)).await?;
        self.file.write_all(&data).await?;
        Ok(data.len() as u64)
    }

    async fn do_flush(&mut self) -> std::io::Result<()> {
        self.file.flush().await?;
        self.file.sync_all().await
    }
}

#[async_trait::async_trait]
impl VolumeTarget for UsbSdMuxTarget {
    async fn read(&mut self, length: u64, offset: u64, completion: crate::ReadCompletion) {
        completion.complete(
            self.do_read(length, offset)
                .await
                .map_err(|e| tonic::Status::internal(e.to_string())),
        );
    }

    async fn write(&mut self, data: Bytes, offset: u64, completion: crate::WriteCompletion) {
        completion.complete(
            self.do_write(data, offset)
                .await
                .map_err(|e| tonic::Status::internal(e.to_string())),
        );
    }

    async fn flush(&mut self, completion: crate::FlushCompletion) {
        completion.complete(
            self.do_flush()
                .await
                .map_err(|e| tonic::Status::internal(e.to_string())),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scsi_model() {
        assert_eq!(
            Model::from_scsi_model("sdmux HS-SD/MMC \n"),
            Some(Model::Classic)
        );
        assert_eq!(Model::from_scsi_model("sdFST HS-SD/MMC"), Some(Model::Fast));
        assert_eq!(Model::from_scsi_model("Flash Reader"), None);
    }

    #[test]
    fn mode_parameters() {
        assert_eq!("dut".parse(), Ok(Mode::Dut));
        assert_eq!("host".parse(), Ok(Mode::Host));
        assert_eq!("off".parse(), Ok(Mode::Off));
        assert!("bogus".parse::<Mode>().is_err());
    }
}
