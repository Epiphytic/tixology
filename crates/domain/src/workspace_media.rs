//! Bounded structural inspection. PNG zlib bytes are checked in bounded scratch
//! storage without producing an image or returning decoded pixels.
use miniz_oxide::{
    DataFormat, MZError, MZFlush, MZStatus,
    inflate::stream::{InflateState, inflate},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Failure;

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
const MAX_INSPECTED: usize = 8 * 1024 * 1024;
const MAX_FRAMES: usize = 4096;
const MAX_PNG_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inspection {
    pub format: String,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub orientation: Option<u16>,
    pub capture_time: Option<String>,
    pub aspect_ratio: Option<String>,
    pub duration_ms: Option<u64>,
    pub sensitive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview_sha256: Option<String>,
}

fn invalid() -> Failure {
    Failure::bad_request("invalid or mismatched media structure")
}

fn truncated<T>() -> Result<T, Failure> {
    Err(invalid())
}

fn big(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes.try_into().expect("four bytes"))
}

fn little(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("four bytes"))
}

fn dimensions(result: &mut Inspection, width: u32, height: u32) -> Result<(), Failure> {
    if !(1..=8192).contains(&width)
        || !(1..=8192).contains(&height)
        || u64::from(width) * u64::from(height) > 33_554_432
    {
        return truncated();
    }
    result.width = Some(width);
    result.height = Some(height);
    let (mut a, mut b) = (width, height);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    result.aspect_ratio = Some(format!("{}:{}", width / a, height / a));
    Ok(())
}

fn result(format: &'static str) -> Inspection {
    Inspection {
        format: format.into(),
        width: None,
        height: None,
        orientation: None,
        capture_time: None,
        aspect_ratio: None,
        duration_ms: None,
        sensitive: false,
        preview_sha256: None,
    }
}

pub(super) fn private_unverified() -> Inspection {
    let mut media = result("unverified");
    media.sensitive = true;
    media
}

const UNSUPPORTED_MEDIA: &[&[u8]] = &[
    b"GIF87a",
    b"GIF89a",
    b"II*\0",
    b"MM\0*",
    b"II+\0",
    b"MM\0+",
    b"IIU\0",
    b"II\x1a\0",
    b"\0MRM",
    b"FUJIFILMCCD-",
    b"8BPS",
    b"\xff\x0a",
    b"\xff\x4f\xff\x51",
    b"\0\0\0\x0cJXL \r\n\x87\n",
    b"\0\0\0\x0cjP  \r\n\x87\n",
    b"\x30\x26\xb2\x75\x8e\x66\xcf\x11\xa6\xd9\0\xaa\0\x62\xce\x6c",
    b"fLaC",
    b"OggS",
    b"\x1a\x45\xdf\xa3",
];

// Whitespace inside a four-byte field is insufficient to identify binary data.
fn binary_field(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).map_or(true, |text| {
        text.chars()
            .any(|character| character.is_control() && !character.is_whitespace())
    })
}

fn olympus_raw(bytes: &[u8]) -> bool {
    let Some(offset) = bytes.get(4..8) else {
        return false;
    };
    if !binary_field(offset) {
        return false;
    }
    let offset = match bytes.get(..4) {
        Some(b"IIRO" | b"IIRS") => little(offset),
        Some(b"MMOR") => big(offset),
        _ => return false,
    };
    (8..=268_435_456).contains(&offset)
}

fn id3_header(bytes: &[u8]) -> bool {
    bytes.starts_with(b"ID3")
        && matches!(bytes.get(3), Some(2..=4))
        && bytes.get(4).is_some_and(|revision| *revision != 255)
        && bytes
            .get(6..10)
            .is_some_and(|size| size.iter().all(|byte| *byte < 128))
}

fn riff_header(bytes: &[u8], total: Option<usize>) -> bool {
    let Some(header) = bytes.get(..12).filter(|header| header.starts_with(b"RIFF")) else {
        return false;
    };
    let form = &header[8..12];
    let size = &header[4..8];
    if matches!(form, b"AVI " | b"AVIX") {
        // An AVI form type plus binary size bytes identifies the media even
        // when the size is malformed. A textual size needs corroboration
        // from the complete byte count to distinguish it from prose.
        return binary_field(size)
            || total.is_some_and(|count| u64::from(little(size)) + 8 == count as u64);
    }
    binary_field(size)
        && (4..=268_435_456).contains(&little(size))
        && form
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b' ')
}

fn kind(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(PNG) {
        Some("image/png")
    } else if bytes.starts_with(b"\xff\xd8") {
        Some("image/jpeg")
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WAVE") {
        Some("audio/wav")
    } else if bytes.get(4..8) == Some(b"ftyp") {
        Some("video/mp4")
    } else if UNSUPPORTED_MEDIA
        .iter()
        .any(|prefix| bytes.starts_with(prefix))
        || olympus_raw(bytes)
        || id3_header(bytes)
        || riff_header(bytes, None)
        || (bytes.first().is_some_and(|first| *first < 32)
            && matches!(
                bytes.get(4..8),
                Some(
                    b"moov"
                        | b"mdat"
                        | b"free"
                        | b"wide"
                        | b"skip"
                        | b"styp"
                        | b"moof"
                        | b"pnot"
                        | b"uuid"
                )
            ))
    {
        Some("unsupported")
    } else {
        None
    }
}

pub(super) struct Inspector {
    declared: String,
    data: Vec<u8>,
    total: usize,
    kind: Option<&'static str>,
    png: Option<Png>,
}

impl Inspector {
    pub fn new(declared: &str) -> Self {
        Self {
            declared: declared
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase(),
            data: Vec::new(),
            total: 0,
            kind: None,
            png: None,
        }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<(), Failure> {
        self.total = self.total.checked_add(bytes.len()).ok_or_else(invalid)?;
        if let Some(png) = &mut self.png {
            return png.push(bytes);
        }
        let prefix = (32usize.saturating_sub(self.data.len())).min(bytes.len());
        self.data.extend_from_slice(&bytes[..prefix]);
        self.kind = self.kind.or_else(|| kind(&self.data));
        if self.kind == Some("image/png") {
            let mut parser = Png::new();
            parser.push(&self.data[PNG.len()..])?;
            parser.push(&bytes[prefix..])?;
            self.data.clear();
            self.png = Some(parser);
            return Ok(());
        }
        if self.kind.is_some()
            || self.declared.starts_with("image/")
            || self.declared.starts_with("audio/")
            || self.declared.starts_with("video/")
        {
            if self.total > MAX_INSPECTED {
                return Err(Failure::new(413, "media inspection byte limit exceeded"));
            }
            self.data.extend_from_slice(&bytes[prefix..]);
        }
        Ok(())
    }

    pub fn finish(self) -> Result<Inspection, Failure> {
        let declared = if self.declared == "audio/x-wav" {
            "audio/wav"
        } else {
            self.declared.as_str()
        };
        let detected = self
            .kind
            .or_else(|| kind(&self.data))
            .or_else(|| riff_header(&self.data, Some(self.total)).then_some("unsupported"));
        let Some(detected) = detected else {
            if declared.starts_with("image/")
                || declared.starts_with("audio/")
                || declared.starts_with("video/")
                || matches!(
                    declared,
                    "application/mp4" | "application/ogg" | "application/vnd.apple.quicktime"
                )
            {
                return truncated();
            }
            return Ok(result("unverified"));
        };
        if declared != detected && declared != "application/octet-stream" {
            return truncated();
        }
        match detected {
            "image/png" => self.png.ok_or_else(invalid)?.finish(),
            "image/jpeg" => jpeg(&self.data),
            "audio/wav" => wave(&self.data),
            "video/mp4" => mp4(&self.data),
            _ => truncated(),
        }
    }
}

pub(super) fn inspect(declared: &str, bytes: &[u8]) -> Result<Inspection, Failure> {
    let mut inspector = Inspector::new(declared);
    inspector.push(bytes)?;
    inspector.finish()
}

const fn crc_table() -> [u32; 256] {
    let mut table = [0; 256];
    let mut index = 0;
    while index < 256 {
        let mut crc = index as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb88320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[index] = crc;
        index += 1;
    }
    table
}
const CRC: [u32; 256] = crc_table();

fn crc_update(value: u32, bytes: &[u8]) -> u32 {
    bytes.iter().fold(value, |value, byte| {
        CRC[((value ^ u32::from(*byte)) & 255) as usize] ^ (value >> 8)
    })
}

struct Png {
    header: Vec<u8>,
    frame: Option<PngFrame>,
    output: Inspection,
    preview: Sha256,
    count: usize,
    pixels: bool,
    pixels_closed: bool,
    palette: bool,
    indexed: bool,
    ended: bool,
    image: Option<PngData>,
}

struct PngFrame {
    tag: [u8; 4],
    left: usize,
    crc: u32,
    trailer: Vec<u8>,
    ihdr: Vec<u8>,
    keep: bool,
}

impl Png {
    fn new() -> Self {
        let mut preview = Sha256::new();
        preview.update(PNG);
        Self {
            header: Vec::with_capacity(8),
            frame: None,
            output: result("image/png"),
            preview,
            count: 0,
            pixels: false,
            pixels_closed: false,
            palette: false,
            indexed: false,
            ended: false,
            image: None,
        }
    }

    fn start(&mut self) -> Result<(), Failure> {
        self.count += 1;
        let size = big(&self.header[..4]) as usize;
        let tag: [u8; 4] = self.header[4..].try_into().unwrap();
        if self.count > MAX_FRAMES
            || !tag.iter().all(u8::is_ascii_alphabetic)
            || tag[2].is_ascii_lowercase()
        {
            return truncated();
        }
        if self.pixels && tag != *b"IDAT" {
            self.pixels_closed = true;
        }
        let keep = match &tag {
            b"IHDR" if self.count == 1 && size == 13 => true,
            _ if self.count == 1 => return truncated(),
            b"PLTE"
                if !self.pixels
                    && !self.palette
                    && (1..=768).contains(&size)
                    && size.is_multiple_of(3) =>
            {
                self.palette = true;
                true
            }
            b"IDAT" if !self.pixels_closed && (!self.indexed || self.palette) => {
                self.pixels = true;
                true
            }
            b"IEND" if size == 0 && self.pixels => true,
            b"IHDR" | b"PLTE" | b"IDAT" | b"IEND" => return truncated(),
            _ if tag[0].is_ascii_uppercase() => return truncated(),
            _ => {
                self.output.sensitive = true;
                false
            }
        };
        if keep {
            self.preview.update(&self.header);
        }
        self.frame = Some(PngFrame {
            tag,
            left: size,
            crc: crc_update(u32::MAX, &tag),
            trailer: Vec::with_capacity(4),
            ihdr: Vec::new(),
            keep,
        });
        self.header.clear();
        Ok(())
    }

    fn push(&mut self, mut bytes: &[u8]) -> Result<(), Failure> {
        while !bytes.is_empty() {
            if self.ended {
                return truncated();
            }
            if self.frame.is_none() {
                let len = (8 - self.header.len()).min(bytes.len());
                self.header.extend_from_slice(&bytes[..len]);
                bytes = &bytes[len..];
                if self.header.len() == 8 {
                    self.start()?;
                }
                continue;
            }
            let frame = self.frame.as_mut().expect("started frame");
            if frame.left > 0 {
                let len = frame.left.min(bytes.len());
                let piece = &bytes[..len];
                if frame.tag == *b"IHDR" {
                    frame.ihdr.extend_from_slice(piece);
                }
                if frame.tag == *b"IDAT" {
                    self.image.as_mut().ok_or_else(invalid)?.push(piece)?;
                }
                frame.crc = crc_update(frame.crc, piece);
                if frame.keep {
                    self.preview.update(piece);
                }
                frame.left -= len;
                bytes = &bytes[len..];
                continue;
            }
            let len = (4 - frame.trailer.len()).min(bytes.len());
            frame.trailer.extend_from_slice(&bytes[..len]);
            bytes = &bytes[len..];
            if frame.trailer.len() == 4 {
                let frame = self.frame.take().expect("completed frame");
                if !frame.crc != big(&frame.trailer) {
                    return truncated();
                }
                if frame.keep {
                    self.preview.update(&frame.trailer);
                }
                if frame.tag == *b"IHDR" {
                    let data = &frame.ihdr;
                    dimensions(&mut self.output, big(&data[..4]), big(&data[4..8]))?;
                    let depth = match data[9] {
                        0 => matches!(data[8], 1 | 2 | 4 | 8 | 16),
                        2 | 4 | 6 => matches!(data[8], 8 | 16),
                        3 => matches!(data[8], 1 | 2 | 4 | 8),
                        _ => false,
                    };
                    if !depth || data[10] != 0 || data[11] != 0 || data[12] > 1 {
                        return truncated();
                    }
                    self.indexed = data[9] == 3;
                    let channels = match data[9] {
                        0 | 3 => 1,
                        2 => 3,
                        4 => 2,
                        6 => 4,
                        _ => return truncated(),
                    };
                    self.image = Some(PngData::new(
                        big(&data[..4]),
                        big(&data[4..8]),
                        channels * usize::from(data[8]),
                        data[12] == 1,
                    )?);
                }
                self.ended = frame.tag == *b"IEND";
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<Inspection, Failure> {
        if !self.ended {
            return truncated();
        }
        let image = self.image.ok_or_else(invalid)?;
        if !image.ended || image.output != image.budget {
            return truncated();
        }
        self.output.preview_sha256 = Some(hex::encode(self.preview.finalize()));
        Ok(self.output)
    }
}

struct PngData {
    decoder: Box<InflateState>,
    input: usize,
    output: usize,
    budget: usize,
    ended: bool,
}

impl PngData {
    fn new(width: u32, height: u32, bits: usize, interlaced: bool) -> Result<Self, Failure> {
        const ADAM7: [(usize, usize, usize, usize); 7] = [
            (0, 0, 8, 8),
            (4, 0, 8, 8),
            (0, 4, 4, 8),
            (2, 0, 4, 4),
            (0, 2, 2, 4),
            (1, 0, 2, 2),
            (0, 1, 1, 2),
        ];
        let passes: &[_] = if interlaced { &ADAM7 } else { &[(0, 0, 1, 1)] };
        let budget: usize = passes
            .iter()
            .map(|&(x, y, dx, dy)| {
                let columns = (width as usize).saturating_sub(x).div_ceil(dx);
                let rows = (height as usize).saturating_sub(y).div_ceil(dy);
                if columns == 0 {
                    0
                } else {
                    ((columns * bits).div_ceil(8) + 1) * rows
                }
            })
            .sum();
        if budget > MAX_PNG_BYTES {
            return Err(Failure::new(413, "PNG scanline byte limit exceeded"));
        }
        Ok(Self {
            decoder: InflateState::new_boxed(DataFormat::Zlib),
            input: 0,
            output: 0,
            budget,
            ended: false,
        })
    }

    fn push(&mut self, mut input: &[u8]) -> Result<(), Failure> {
        self.input = self.input.checked_add(input.len()).ok_or_else(invalid)?;
        if self.input > MAX_PNG_BYTES {
            return Err(Failure::new(413, "PNG compressed byte limit exceeded"));
        }
        if self.ended && !input.is_empty() {
            return truncated();
        }
        let mut scratch = [0u8; 4096];
        while !input.is_empty() {
            let available = (self.budget - self.output + 1).min(scratch.len());
            let decompressed = inflate(
                &mut self.decoder,
                input,
                &mut scratch[..available],
                MZFlush::None,
            );
            self.output += decompressed.bytes_written;
            input = &input[decompressed.bytes_consumed..];
            if self.output > self.budget {
                return truncated();
            }
            match decompressed.status {
                Ok(MZStatus::StreamEnd) if input.is_empty() => {
                    self.ended = true;
                    return Ok(());
                }
                Ok(MZStatus::Ok)
                    if decompressed.bytes_consumed != 0 || decompressed.bytes_written != 0 => {}
                Err(MZError::Buf) if input.is_empty() => return Ok(()),
                _ => return truncated(),
            }
            // The decoder may buffer the final output after consuming all
            // input. Drain that bounded backlog before inspecting another chunk.
            if input.is_empty() && decompressed.bytes_written == available {
                self.drain(&mut scratch)?;
            }
        }
        Ok(())
    }

    fn drain(&mut self, scratch: &mut [u8]) -> Result<(), Failure> {
        loop {
            let available = (self.budget - self.output + 1).min(scratch.len());
            let result = inflate(
                &mut self.decoder,
                &[],
                &mut scratch[..available],
                MZFlush::None,
            );
            self.output += result.bytes_written;
            if self.output > self.budget {
                return truncated();
            }
            match result.status {
                Ok(MZStatus::StreamEnd) => {
                    self.ended = true;
                    return Ok(());
                }
                Ok(MZStatus::Ok) if result.bytes_written == available => {}
                Ok(MZStatus::Ok) | Err(MZError::Buf) => return Ok(()),
                _ => return truncated(),
            }
        }
    }
}

fn wave(bytes: &[u8]) -> Result<Inspection, Failure> {
    let mut output = result("audio/wav");
    if (little(&bytes[4..8]) as usize).checked_add(8) != Some(bytes.len()) {
        return truncated();
    }
    let mut rest = &bytes[12..];
    let mut sample = None;
    let mut audio = None;
    for _ in 0..MAX_FRAMES {
        if rest.is_empty() {
            let (rate, align) = sample.ok_or_else(invalid)?;
            let length: usize = audio.ok_or_else(invalid)?;
            if !length.is_multiple_of(align) {
                return truncated();
            }
            output.duration_ms = Some(length as u64 * 1000 / u64::from(rate));
            return Ok(output);
        }
        let header = rest.get(..8).ok_or_else(invalid)?;
        let size = little(&header[4..]) as usize;
        let span = size.checked_add(8 + size % 2).ok_or_else(invalid)?;
        let data = rest.get(8..span).ok_or_else(invalid)?;
        match &header[..4] {
            b"fmt " if size == 16 && sample.is_none() => {
                let encoding = u16::from_le_bytes(data[..2].try_into().unwrap());
                let channels = u16::from_le_bytes(data[2..4].try_into().unwrap());
                let hz = little(&data[4..8]);
                let rate = little(&data[8..12]);
                let align = u16::from_le_bytes(data[12..14].try_into().unwrap());
                let bits = u16::from_le_bytes(data[14..16].try_into().unwrap());
                if encoding != 1
                    || !(1..=8).contains(&channels)
                    || !(1..=192000).contains(&hz)
                    || !matches!(bits, 8 | 16 | 24 | 32)
                    || align != channels * (bits / 8)
                    || Some(rate) != hz.checked_mul(u32::from(align))
                {
                    return truncated();
                }
                sample = Some((rate, usize::from(align)));
            }
            b"data" if audio.is_none() && sample.is_some() => audio = Some(size),
            b"fmt " | b"data" => return truncated(),
            _ => output.sensitive = true,
        }
        rest = &rest[span..];
    }
    truncated()
}

fn exif_orientation(exif: &[u8]) -> Option<u16> {
    let tiff = exif.strip_prefix(b"Exif\0\0")?;
    let big_endian = match tiff.get(..4)? {
        b"II*\0" => false,
        b"MM\0*" => true,
        _ => return None,
    };
    let word = |bytes: &[u8]| {
        let pair = [bytes[0], bytes[1]];
        if big_endian {
            u16::from_be_bytes(pair)
        } else {
            u16::from_le_bytes(pair)
        }
    };
    let offset = tiff.get(4..8)?.try_into().ok()?;
    let offset = if big_endian {
        u32::from_be_bytes(offset)
    } else {
        u32::from_le_bytes(offset)
    } as usize;
    let ifd = tiff.get(offset..)?;
    let count = usize::from(word(ifd.get(..2)?)).min(256);
    ifd.get(2..)?
        .as_chunks::<12>()
        .0
        .iter()
        .take(count)
        .find_map(|row| {
            if word(&row[..2]) != 0x0112 || word(&row[2..4]) != 3 {
                return None;
            }
            let count = if big_endian {
                [0, 0, 0, 1]
            } else {
                [1, 0, 0, 0]
            };
            if row[4..8] != count {
                return None;
            }
            let value = word(&row[8..10]);
            (1..=8).contains(&value).then_some(value)
        })
}

fn exif_capture_time(exif: &[u8]) -> Option<String> {
    let tiff = exif.strip_prefix(b"Exif\0\0")?;
    let big_endian = match tiff.get(..4)? {
        b"II*\0" => false,
        b"MM\0*" => true,
        _ => return None,
    };
    let u16_at = |bytes: &[u8]| {
        let word = [bytes[0], bytes[1]];
        if big_endian {
            u16::from_be_bytes(word)
        } else {
            u16::from_le_bytes(word)
        }
    };
    let u32_at = |bytes: &[u8]| {
        let word = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if big_endian {
            u32::from_be_bytes(word)
        } else {
            u32::from_le_bytes(word)
        }
    };
    let row = |offset: usize, tag: u16| {
        let bytes = tiff.get(offset..)?;
        let count = usize::from(u16_at(bytes.get(..2)?));
        if count > 256 {
            return None;
        }
        bytes
            .get(2..)?
            .as_chunks::<12>()
            .0
            .iter()
            .take(count)
            .find(|row| u16_at(*row) == tag)
    };
    let exif_ifd = row(u32_at(tiff.get(4..8)?) as usize, 0x8769)?;
    if u16_at(&exif_ifd[2..]) != 4 || u32_at(&exif_ifd[4..]) != 1 {
        return None;
    }
    let date = row(u32_at(&exif_ifd[8..]) as usize, 0x9003)?;
    if u16_at(&date[2..]) != 2 || u32_at(&date[4..]) != 20 {
        return None;
    }
    let value = tiff.get(u32_at(&date[8..]) as usize..)?.get(..20)?;
    let text = std::str::from_utf8(value.strip_suffix(b"\0")?).ok()?;
    let parsed = chrono::NaiveDateTime::parse_from_str(text, "%Y:%m:%d %H:%M:%S").ok()?;
    (parsed.format("%Y:%m:%d %H:%M:%S").to_string() == text).then_some(text.into())
}

fn jpeg(bytes: &[u8]) -> Result<Inspection, Failure> {
    let mut output = result("image/jpeg");
    let mut cursor = 2;
    let mut preview = Sha256::new();
    preview.update(&bytes[..2]);
    let mut scanning = false;
    let mut scanned = false;
    for _ in 0..MAX_FRAMES {
        if scanning {
            let scan_start = cursor;
            loop {
                let advance = bytes
                    .get(cursor..)
                    .ok_or_else(invalid)?
                    .iter()
                    .position(|b| *b == 0xff)
                    .ok_or_else(invalid)?;
                cursor += advance;
                let marker = *bytes.get(cursor + 1).ok_or_else(invalid)?;
                if matches!(marker, 0x00 | 0xd0..=0xd7) {
                    cursor += 2;
                } else if marker == 0xff {
                    cursor += 1;
                } else {
                    break;
                }
            }
            preview.update(&bytes[scan_start..cursor]);
            scanning = false;
        }
        let marker_start = cursor;
        if bytes.get(cursor) != Some(&0xff) {
            return truncated();
        }
        while bytes.get(cursor) == Some(&0xff) {
            cursor += 1;
        }
        let tag = *bytes.get(cursor).ok_or_else(invalid)?;
        cursor += 1;
        if tag == 0xd9 {
            if cursor != bytes.len() || !scanned || output.width.is_none() {
                return truncated();
            }
            preview.update(&bytes[marker_start..cursor]);
            output.preview_sha256 = Some(hex::encode(preview.finalize()));
            return Ok(output);
        }
        if matches!(tag, 0 | 0xd0..=0xd8 | 1) {
            return truncated();
        }
        let size = u16::from_be_bytes(
            bytes
                .get(cursor..cursor + 2)
                .ok_or_else(invalid)?
                .try_into()
                .unwrap(),
        ) as usize;
        let end = cursor + size;
        let data = bytes.get(cursor + 2..end).ok_or_else(invalid)?;
        match tag {
            0xc0..=0xc2 if output.width.is_none() && data.len() >= 6 && data[0] == 8 => {
                dimensions(
                    &mut output,
                    u32::from(u16::from_be_bytes([data[3], data[4]])),
                    u32::from(u16::from_be_bytes([data[1], data[2]])),
                )?;
                if !matches!(data[5], 1 | 3 | 4) || data.len() != 6 + usize::from(data[5]) * 3 {
                    return truncated();
                }
            }
            0xda if output.width.is_some()
                && !data.is_empty()
                && (1..=4).contains(&data[0])
                && data.len() == 4 + usize::from(data[0]) * 2 =>
            {
                scanning = true;
                scanned = true;
            }
            0xc4 if huffman_tables(data) => {}
            0xdb if quantization_tables(data) => {}
            0xdd if data.len() == 2 => {}
            0xe1 => {
                output.sensitive = true;
                output.orientation = output.orientation.or_else(|| exif_orientation(data));
                output.capture_time = output.capture_time.or_else(|| exif_capture_time(data));
            }
            0xe0..=0xef | 0xfe => output.sensitive = true,
            _ => return truncated(),
        }
        if !matches!(tag, 0xe0..=0xef | 0xfe) {
            preview.update(&bytes[marker_start..end]);
        }
        cursor = end;
    }
    truncated()
}

fn quantization_tables(mut table: &[u8]) -> bool {
    let mut seen = 0;
    while let Some((&header, rest)) = table.split_first() {
        let index = header & 15;
        let precision = header >> 4;
        if index > 3 || precision > 1 || seen & (1 << index) != 0 {
            return false;
        }
        seen |= 1 << index;
        let width = usize::from(precision) + 1;
        let Some((entries, tail)) = rest.split_at_checked(width * 64) else {
            return false;
        };
        if entries
            .chunks_exact(width)
            .any(|entry| entry.iter().all(|byte| *byte == 0))
        {
            return false;
        }
        table = tail;
    }
    seen != 0
}

fn huffman_tables(mut table: &[u8]) -> bool {
    let mut seen = 0;
    while let Some(header) = table.first().copied() {
        let index = header & 15;
        let class = header >> 4;
        let Some(counts) = table.get(1..17) else {
            return false;
        };
        if index > 3 || class > 1 || seen & (1 << (class * 4 + index)) != 0 {
            return false;
        }
        seen |= 1 << (class * 4 + index);
        let mut remaining = 1i32;
        let mut symbols = 0;
        for &count in counts {
            remaining = remaining * 2 - i32::from(count);
            if remaining < 0 {
                return false;
            }
            symbols += usize::from(count);
        }
        if !(1..=256).contains(&symbols) {
            return false;
        }
        let Some(rest) = table.get(17 + symbols..) else {
            return false;
        };
        table = rest;
    }
    seen != 0
}

fn mp4(bytes: &[u8]) -> Result<Inspection, Failure> {
    let mut output = result("video/mp4");
    // Arbitrary ISO BMFF sample and metadata boxes are never presumed private-safe.
    output.sensitive = true;
    let mut count = 0;
    let mut movie = false;
    let mut media = false;
    boxes(bytes, 0, &mut count, &mut |depth, tag, data| {
        match tag {
            b"ftyp" if depth == 0 && count_format(data) => {}
            b"ftyp" => return truncated(),
            b"moov" if depth == 0 => movie = true,
            b"mdat" if depth == 0 && !data.is_empty() => media = true,
            b"mvhd" if depth == 1 => {
                let (timescale, duration, created) = match data.first() {
                    Some(0) if data.len() >= 100 => (
                        big(&data[12..16]),
                        u64::from(big(&data[16..20])),
                        u64::from(big(&data[4..8])),
                    ),
                    Some(1) if data.len() >= 112 => (
                        big(&data[20..24]),
                        u64::from_be_bytes(data[24..32].try_into().unwrap()),
                        u64::from_be_bytes(data[4..12].try_into().unwrap()),
                    ),
                    _ => return truncated(),
                };
                if timescale == 0 {
                    return truncated();
                }
                output.capture_time = created
                    .checked_sub(2_082_844_800)
                    .filter(|seconds| *seconds <= 253_402_300_799)
                    .and_then(|seconds| chrono::DateTime::from_timestamp(seconds as i64, 0))
                    .map(|date| date.format("%Y-%m-%dT%H:%M:%SZ").to_string());
                output.duration_ms = duration.checked_mul(1000).map(|n| n / u64::from(timescale));
            }
            b"tkhd" if depth == 2 && data.len() >= 84 => {
                let width = big(&data[data.len() - 8..data.len() - 4]) >> 16;
                let height = big(&data[data.len() - 4..]) >> 16;
                if width != 0 || height != 0 {
                    dimensions(&mut output, width, height)?;
                }
            }
            _ => {}
        }
        Ok(())
    })?;
    if !movie || !media || output.duration_ms.is_none() {
        return truncated();
    }
    Ok(output)
}

fn count_format(data: &[u8]) -> bool {
    data.len() >= 8 && data.len().is_multiple_of(4)
}

fn boxes(
    mut bytes: &[u8],
    depth: usize,
    count: &mut usize,
    visit: &mut impl FnMut(usize, &[u8], &[u8]) -> Result<(), Failure>,
) -> Result<(), Failure> {
    if depth > 8 {
        return truncated();
    }
    while !bytes.is_empty() {
        *count += 1;
        let header = bytes.get(..8).ok_or_else(invalid)?;
        let length = big(&header[..4]) as usize;
        if *count > MAX_FRAMES || length < 8 {
            return truncated();
        }
        let data = bytes.get(8..length).ok_or_else(invalid)?;
        let tag = &header[4..];
        visit(depth, tag, data)?;
        if matches!(
            tag,
            b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" | b"udta"
        ) {
            boxes(data, depth + 1, count, visit)?;
        }
        bytes = &bytes[length..];
    }
    Ok(())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Options {
    pub retain_location: bool,
    pub display_location: bool,
    pub capture_time: bool,
    pub source_id: Option<String>,
    pub source_sha256: Option<String>,
}

impl Options {
    pub fn recovery(body: &[u8]) -> Result<Self, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Consent {
            retain_location: bool,
            display_location: bool,
        }
        let consent: Consent = serde_json::from_slice(body).map_err(|_| {
            Failure::bad_request("raw recovery requires explicit retention and display consent")
        })?;
        if !consent.retain_location || !consent.display_location {
            return Err(Failure::bad_request(
                "raw recovery requires explicit retention and display consent",
            ));
        }
        Ok(Self {
            retain_location: true,
            display_location: true,
            ..Self::default()
        })
    }

    pub fn permit(&self, media: &Inspection) -> Result<(), Failure> {
        if media.sensitive && !self.retain_location {
            return Err(Failure::bad_request(
                "sensitive media requires explicit original retention",
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), Failure> {
        if (self.display_location || self.capture_time) && !self.retain_location
            || self.source_id.is_some() != self.source_sha256.is_some()
            || self
                .source_id
                .as_deref()
                .is_some_and(|id| !super::workspace_artifacts::id_valid(id))
            || self.source_id.is_some()
                && (self.retain_location || self.display_location || self.capture_time)
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(buffer: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
        buffer.extend_from_slice(&(data.len() as u32).to_be_bytes());
        buffer.extend_from_slice(tag);
        buffer.extend_from_slice(data);
        let crc = !crc_update(crc_update(u32::MAX, tag), data);
        buffer.extend_from_slice(&crc.to_be_bytes());
    }

    fn fixture_png(width: u32) -> Vec<u8> {
        let mut buffer = PNG.to_vec();
        let mut header = width.to_be_bytes().to_vec();
        header.extend_from_slice(&1u32.to_be_bytes());
        header.extend_from_slice(&[8, 2, 0, 0, 0]);
        chunk(&mut buffer, b"IHDR", &header);
        let scanline = vec![0; width as usize * 3 + 1];
        chunk(
            &mut buffer,
            b"IDAT",
            &miniz_oxide::deflate::compress_to_vec_zlib(&scanline, 1),
        );
        chunk(&mut buffer, b"IEND", &[]);
        buffer
    }

    #[test]
    fn text_like_avi_size_requires_the_actual_length_to_match() {
        for form in [b"AVI ", b"AVIX"] {
            let mut header = b"RIFF ab\n".to_vec();
            header.extend_from_slice(form);
            let matching = little(&header[4..8]) as usize + 8;
            assert!(matching < 268_435_456);
            for (total, rejected) in [(matching - 1, false), (matching, true)] {
                let mut inspector = Inspector::new("application/octet-stream");
                inspector.push(&header[..7]).unwrap();
                inspector.push(&header[7..]).unwrap();
                // Only the prefix and running byte count are used at finish.
                inspector.total = total;
                assert_eq!(inspector.finish().is_err(), rejected);
            }
        }
    }

    #[test]
    fn png_split_boundaries_crc_and_overflow() {
        let fixture = fixture_png(2);
        let expected = inspect("image/png", &fixture).unwrap();
        assert_eq!(expected.aspect_ratio.as_deref(), Some("2:1"));
        let mut parser = Inspector::new("application/octet-stream");
        for byte in &fixture {
            parser.push(std::slice::from_ref(byte)).unwrap();
        }
        assert_eq!(parser.finish().unwrap(), expected);
        assert!(inspect("image/png", &fixture[..fixture.len() - 1]).is_err());
        let mut broken = fixture.clone();
        broken[24] ^= 1;
        assert!(inspect("image/png", &broken).is_err());
        let mut overflow = fixture;
        overflow[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(inspect("image/png", &overflow).is_err());
        assert!(inspect("image/png", &fixture_png(8193)).is_err());
    }

    #[test]
    fn png_inflate_backpressure_bomb_and_trailer_checks() {
        let wide = fixture_png(2048);
        let expected = inspect("image/png", &wide).unwrap();
        let mut parser = Inspector::new("IMAGE/PNG");
        for piece in wide.chunks(3) {
            parser.push(piece).unwrap();
        }
        assert_eq!(parser.finish().unwrap(), expected);
        let tiny = fixture_png(2);
        let mut frame = tiny[..33].to_vec();
        let bomb = miniz_oxide::deflate::compress_to_vec_zlib(&[0; 100_000], 1);
        chunk(&mut frame, b"IDAT", &bomb);
        chunk(&mut frame, b"IEND", &[]);
        assert!(inspect("image/png", &frame).is_err());
        frame.truncate(33);
        let mut trailer = miniz_oxide::deflate::compress_to_vec_zlib(&[0; 7], 1);
        trailer.extend_from_slice(b"private coordinates");
        chunk(&mut frame, b"IDAT", &trailer);
        chunk(&mut frame, b"IEND", &[]);
        assert!(inspect("image/png", &frame).is_err());
    }

    #[test]
    fn wav_duration_and_generic_fallback() {
        let mut wave = b"RIFF\x26\0\0\0WAVEfmt \x10\0\0\0".to_vec();
        wave.extend_from_slice(&[1, 0, 1, 0, 0x40, 0x1f, 0, 0, 0x40, 0x1f, 0, 0, 1, 0, 8, 0]);
        wave.extend_from_slice(b"data\x02\0\0\0\x7f\x80");
        assert_eq!(inspect("audio/wav", &wave).unwrap().format, "audio/wav");
        assert!(inspect("audio/wav", &wave[..wave.len() - 1]).is_err());
        assert!(inspect("application/octet-stream", b"GIF89a").is_err());
        assert_eq!(
            inspect("application/octet-stream", b"notes")
                .unwrap()
                .format,
            "unverified"
        );
    }

    #[test]
    fn jpeg_exif_orientation_is_bounded() {
        let value = b"Exif\0\0II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0\x06\0\0\0";
        assert_eq!(exif_orientation(value), Some(6));
        assert_eq!(exif_orientation(&value[..value.len() - 1]), None);
        let mut overflow = value.to_vec();
        overflow[10..14].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(exif_orientation(&overflow), None);
    }

    #[test]
    fn mp4_box_lengths_and_nesting_are_bounded() {
        fn boxed(kind: &[u8; 4], value: &[u8]) -> Vec<u8> {
            let mut out = ((value.len() + 8) as u32).to_be_bytes().to_vec();
            out.extend_from_slice(kind);
            out.extend_from_slice(value);
            out
        }
        let mut fixture = boxed(b"ftyp", b"isom\0\0\0\0isom");
        let mut time = [0u8; 100];
        time[12..16].copy_from_slice(&1000u32.to_be_bytes());
        time[16..20].copy_from_slice(&2000u32.to_be_bytes());
        fixture.extend_from_slice(&boxed(b"moov", &boxed(b"mvhd", &time)));
        fixture.extend_from_slice(&boxed(b"mdat", &[1, 2, 3]));
        let inspected = inspect("video/mp4", &fixture).unwrap();
        assert_eq!(inspected.duration_ms, Some(2000));
        assert!(inspected.sensitive);
        assert!(inspect("video/mp4", &fixture[..fixture.len() - 1]).is_err());
        let mut data = boxed(b"free", &[]);
        for _ in 0..9 {
            data = boxed(b"udta", &data);
        }
        assert!(boxes(&data, 0, &mut 0, &mut |_, _, _| Ok(())).is_err());
    }
}
