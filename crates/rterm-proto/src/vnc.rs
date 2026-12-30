//! VNC (RFB 3.8) client: version/security handshake (None and VNC Auth via
//! DES), Raw and CopyRect encodings, DesktopSize pseudo-encoding, and
//! pointer/keyboard input. Pixel format is fixed to 32-bit little-endian
//! BGRX which is converted to RGBA for display.

use anyhow::{Context, Result, bail};
use des::cipher::{Block, BlockCipherEncrypt, KeyInit};
use flate2::{Decompress, FlushDecompress, Status};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;
use tokio::sync::mpsc;

pub const SEC_NONE: u8 = 1;
pub const SEC_VNC_AUTH: u8 = 2;
pub const SEC_VENCRYPT: u8 = 19;

/// VeNCrypt subtype IDs (wire values, big-endian u32).
pub const VENCRYPT_X509_VNC: u32 = 261;
pub const VENCRYPT_X509_PLAIN: u32 = 262;

pub const ENC_RAW: i32 = 0;
pub const ENC_COPY_RECT: i32 = 1;
pub const ENC_HEXTILE: i32 = 5;
pub const ENC_TIGHT: i32 = 7;
pub const ENC_ZRLE: i32 = 16;
pub const ENC_DESKTOP_SIZE: i32 = -223;
pub const ENC_LAST_RECT: i32 = -224;

/// 32bpp, depth 24, little-endian, true colour, shifts R=16 G=8 B=0.
const PIXEL_FORMAT: [u8; 16] = [
    32, 24, 0, 1, // bpp, depth, big-endian, true-colour
    0, 255, 0, 255, 0, 255, // rmax, gmax, bmax
    16, 8, 0, // rshift, gshift, bshift
    0, 0, 0, // padding
];

fn read_exact(s: &mut impl Read, buf: &mut [u8]) -> Result<()> {
    s.read_exact(buf).context("reading from VNC server")
}

fn read_u8(s: &mut impl Read) -> Result<u8> {
    let mut b = [0u8; 1];
    read_exact(s, &mut b)?;
    Ok(b[0])
}

fn read_u16(s: &mut impl Read) -> Result<u16> {
    let mut b = [0u8; 2];
    read_exact(s, &mut b)?;
    Ok(u16::from_be_bytes(b))
}

fn read_u32(s: &mut impl Read) -> Result<u32> {
    let mut b = [0u8; 4];
    read_exact(s, &mut b)?;
    Ok(u32::from_be_bytes(b))
}

fn read_reason(s: &mut impl Read) -> Result<String> {
    let len = read_u32(s)? as usize;
    if len > 16 * 1024 * 1024 {
        bail!("VNC reason string too large ({len})");
    }
    let mut buf = vec![0u8; len];
    read_exact(s, &mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RfbHandshake {
    pub width: u16,
    pub height: u16,
    pub name: String,
    pub security: u8,
}

/// Compute the 16-byte VNC authentication response for a 16-byte challenge.
/// VNC uses DES-ECB with the password padded/truncated to 8 bytes and every
/// key byte bit-reversed.
pub fn vnc_auth_response(password: &str, challenge: &[u8; 16]) -> [u8; 16] {
    let mut key = [0u8; 8];
    for (dst, src) in key.iter_mut().zip(password.as_bytes().iter()) {
        *dst = src.reverse_bits();
    }
    let cipher = des::Des::new(&key.into());
    let mut out = [0u8; 16];
    for (i, chunk) in challenge.chunks_exact(8).enumerate() {
        let mut block = Block::<des::Des>::default();
        block.copy_from_slice(chunk);
        cipher.encrypt_block(&mut block);
        out[i * 8..i * 8 + 8].copy_from_slice(&block);
    }
    out
}

pub fn set_pixel_format_msg() -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&PIXEL_FORMAT);
    out
}

pub fn set_encodings_msg() -> Vec<u8> {
    // Order expresses preference: Tight/ZRLE/Hextile compress well; Raw is the
    // universal fallback.
    let encodings = [ENC_TIGHT, ENC_ZRLE, ENC_HEXTILE, ENC_COPY_RECT, ENC_RAW, ENC_DESKTOP_SIZE];
    let mut out = Vec::with_capacity(4 + encodings.len() * 4);
    out.push(2);
    out.push(0);
    out.extend_from_slice(&(encodings.len() as u16).to_be_bytes());
    for enc in encodings {
        out.extend_from_slice(&enc.to_be_bytes());
    }
    out
}

pub fn fb_update_request(incremental: bool, x: u16, y: u16, width: u16, height: u16) -> [u8; 10] {
    let mut out = [0u8; 10];
    out[0] = 3;
    out[1] = u8::from(incremental);
    out[2..4].copy_from_slice(&x.to_be_bytes());
    out[4..6].copy_from_slice(&y.to_be_bytes());
    out[6..8].copy_from_slice(&width.to_be_bytes());
    out[8..10].copy_from_slice(&height.to_be_bytes());
    out
}

pub fn key_event(down: bool, keysym: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0] = 4;
    out[1] = u8::from(down);
    out[2..4].copy_from_slice(&0u16.to_be_bytes());
    out[4..8].copy_from_slice(&keysym.to_be_bytes());
    out
}

pub fn pointer_event(mask: u8, x: u16, y: u16) -> [u8; 6] {
    let mut out = [0u8; 6];
    out[0] = 5;
    out[1] = mask;
    out[2..4].copy_from_slice(&x.to_be_bytes());
    out[4..6].copy_from_slice(&y.to_be_bytes());
    out
}

/// Remote framebuffer in RGBA8 layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameBuffer {
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

impl FrameBuffer {
    pub fn new(width: u16, height: u16) -> Self {
        Self {
            width,
            height,
            rgba: vec![0u8; width as usize * height as usize * 4],
        }
    }

    pub fn resize(&mut self, width: u16, height: u16) {
        *self = Self::new(width, height);
    }

    /// Apply a Raw-encoded rectangle in BGRX byte order.
    pub fn apply_raw(&mut self, x: u16, y: u16, w: u16, h: u16, bgrx: &[u8]) -> Result<()> {
        if x as u32 + w as u32 > self.width as u32 || y as u32 + h as u32 > self.height as u32 {
            bail!("VNC raw rectangle out of bounds: {x},{y} {w}x{h} on {}x{}", self.width, self.height);
        }
        if bgrx.len() < w as usize * h as usize * 4 {
            bail!("VNC raw rectangle data too short");
        }
        for row in 0..h as usize {
            let dst_y = y as usize + row;
            let src_row = row * w as usize * 4;
            let dst_row = (dst_y * self.width as usize + x as usize) * 4;
            for col in 0..w as usize {
                let s = src_row + col * 4;
                let d = dst_row + col * 4;
                self.rgba[d] = bgrx[s + 2];
                self.rgba[d + 1] = bgrx[s + 1];
                self.rgba[d + 2] = bgrx[s];
                self.rgba[d + 3] = 255;
            }
        }
        Ok(())
    }

    /// Apply a rectangle that is already in RGBA byte order.
    pub fn apply_rgba(&mut self, x: u16, y: u16, w: u16, h: u16, rgba: &[u8]) -> Result<()> {
        if x as u32 + w as u32 > self.width as u32 || y as u32 + h as u32 > self.height as u32 {
            bail!("VNC rectangle out of bounds: {x},{y} {w}x{h} on {}x{}", self.width, self.height);
        }
        if rgba.len() < w as usize * h as usize * 4 {
            bail!("VNC rectangle data too short");
        }
        let row_bytes = w as usize * 4;
        let stride = self.width as usize * 4;
        for row in 0..h as usize {
            let src = row * row_bytes;
            let dst = (y as usize + row) * stride + x as usize * 4;
            self.rgba[dst..dst + row_bytes].copy_from_slice(&rgba[src..src + row_bytes]);
        }
        Ok(())
    }

    /// Apply a CopyRect rectangle (handles overlapping source/destination).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_copy_rect(
        &mut self,
        dst_x: u16,
        dst_y: u16,
        w: u16,
        h: u16,
        src_x: u16,
        src_y: u16,
    ) -> Result<()> {
        if dst_x as u32 + w as u32 > self.width as u32
            || dst_y as u32 + h as u32 > self.height as u32
            || src_x as u32 + w as u32 > self.width as u32
            || src_y as u32 + h as u32 > self.height as u32
        {
            bail!("VNC copy rectangle out of bounds");
        }
        let stride = self.width as usize * 4;
        let row_bytes = w as usize * 4;
        let mut tmp = vec![0u8; row_bytes * h as usize];
        for row in 0..h as usize {
            let s = (src_y as usize + row) * stride + src_x as usize * 4;
            tmp[row * row_bytes..(row + 1) * row_bytes].copy_from_slice(&self.rgba[s..s + row_bytes]);
        }
        for row in 0..h as usize {
            let d = (dst_y as usize + row) * stride + dst_x as usize * 4;
            self.rgba[d..d + row_bytes].copy_from_slice(&tmp[row * row_bytes..(row + 1) * row_bytes]);
        }
        Ok(())
    }

    /// Extract a sub-rectangle as RGBA bytes.
    pub fn crop_rgba(&self, x: u16, y: u16, w: u16, h: u16) -> Vec<u8> {
        let stride = self.width as usize * 4;
        let row_bytes = w as usize * 4;
        let mut out = Vec::with_capacity(row_bytes * h as usize);
        for row in 0..h as usize {
            let s = (y as usize + row) * stride + x as usize * 4;
            out.extend_from_slice(&self.rgba[s..s + row_bytes]);
        }
        out
    }

    pub fn to_ppm(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.rgba.len() / 4 * 3 + 32);
        out.extend_from_slice(format!("P6\n{} {}\n255\n", self.width, self.height).as_bytes());
        for px in self.rgba.chunks_exact(4) {
            out.extend_from_slice(&px[..3]);
        }
        out
    }
}

/// Persistent zlib inflate state shared across VNC rectangles (one stream for
/// ZRLE, four for Tight's per-stream reset semantics).
#[derive(Default)]
pub struct VncDecoders {
    zrle: Option<Decompress>,
    tight: [Option<Decompress>; 4],
}

/// Compact-pixel (CPIXEL) byte width for the pixel format we request
/// (32bpp, depth 24, little-endian: the 3 low bytes hold B, G, R).
const CPIXEL_BYTES: usize = 3;

fn zlib_decompress(decomp: &mut Decompress, input: &[u8], max_out: usize) -> Result<Vec<u8>> {
    let start_in = decomp.total_in();
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let consumed = (decomp.total_in() - start_in) as usize;
        if consumed > input.len() {
            bail!("zlib internal input accounting error");
        }
        let before_out = decomp.total_out();
        let status = decomp
            .decompress(&input[consumed..], &mut buf, FlushDecompress::Sync)
            .map_err(|e| anyhow::anyhow!("zlib decompression failed: {e}"))?;
        let produced = (decomp.total_out() - before_out) as usize;
        out.extend_from_slice(&buf[..produced]);
        if out.len() > max_out {
            bail!("zlib stream expands beyond {} bytes", max_out);
        }
        match status {
            Status::StreamEnd => break,
            Status::Ok | Status::BufError => {
                let new_consumed = (decomp.total_in() - start_in) as usize;
                if produced == 0 && (new_consumed >= input.len() || new_consumed == consumed) {
                    break;
                }
            }
        }
    }
    Ok(out)
}

fn cpixel_to_rgba(px: &[u8]) -> [u8; 4] {
    [px[2], px[1], px[0], 255]
}

fn fill_rect(fb: &mut FrameBuffer, x: usize, y: usize, w: usize, h: usize, rgba: [u8; 4]) -> Result<()> {
    if x + w > fb.width as usize || y + h > fb.height as usize {
        bail!("VNC rectangle fill out of bounds");
    }
    let stride = fb.width as usize * 4;
    for row in y..y + h {
        let mut d = row * stride + x * 4;
        for _ in 0..w {
            fb.rgba[d..d + 4].copy_from_slice(&rgba);
            d += 4;
        }
    }
    Ok(())
}

/// Decode a Hextile-encoded rectangle (16x16 tiles with raw/background/foreground/
/// subrectangle sub-encodings) straight from the stream.
pub fn read_hextile<S: Read>(stream: &mut S, fb: &mut FrameBuffer, x: u16, y: u16, w: u16, h: u16) -> Result<()> {
    if x as u32 + w as u32 > fb.width as u32 || y as u32 + h as u32 > fb.height as u32 {
        bail!("VNC Hextile rectangle out of bounds");
    }
    const RAW: u8 = 1;
    const BG: u8 = 2;
    const FG: u8 = 4;
    const ANY_SUBRECTS: u8 = 8;
    const SUBRECTS_COLOURED: u8 = 16;

    let mut bg = [0u8; 4]; // BGRX
    let mut fg = [0u8; 4];
    let mut ty = 0u16;
    while ty < h {
        let th = (h - ty).min(16);
        let mut tx = 0u16;
        while tx < w {
            let tw = (w - tx).min(16);
            let sub = read_u8(stream)?;
            let abs_x = x + tx;
            let abs_y = y + ty;
            if sub & RAW != 0 {
                let mut raw = vec![0u8; tw as usize * th as usize * 4];
                read_exact(stream, &mut raw)?;
                fb.apply_raw(abs_x, abs_y, tw, th, &raw)?;
            } else {
                if sub & BG != 0 {
                    read_exact(stream, &mut bg)?;
                }
                if sub & FG != 0 {
                    read_exact(stream, &mut fg)?;
                }
                // Background fills the whole tile.
                fill_rect(
                    fb,
                    abs_x as usize,
                    abs_y as usize,
                    tw as usize,
                    th as usize,
                    [bg[2], bg[1], bg[0], 255],
                )?;
                if sub & ANY_SUBRECTS != 0 {
                    let count = read_u8(stream)?;
                    for _ in 0..count {
                        let colour = if sub & SUBRECTS_COLOURED != 0 {
                            let mut c = [0u8; 4];
                            read_exact(stream, &mut c)?;
                            [c[2], c[1], c[0], 255]
                        } else {
                            [fg[2], fg[1], fg[0], 255]
                        };
                        let sx = read_u8(stream)? as usize;
                        let sy = read_u8(stream)? as usize;
                        let sw = read_u8(stream)? as usize + 1;
                        let sh = read_u8(stream)? as usize + 1;
                        // Subrectangles are clipped to the tile.
                        if sx < tw as usize && sy < th as usize {
                            let cw = sw.min(tw as usize - sx);
                            let ch = sh.min(th as usize - sy);
                            fill_rect(fb, abs_x as usize + sx, abs_y as usize + sy, cw, ch, colour)?;
                        }
                    }
                }
            }
            tx += tw;
        }
        ty += th;
    }
    Ok(())
}

/// Decode already-inflated ZRLE tile data (subencoding byte + payload).
pub fn apply_zrle_data(fb: &mut FrameBuffer, x: u16, y: u16, w: u16, h: u16, plain: &[u8]) -> Result<()> {
    if x as u32 + w as u32 > fb.width as u32 || y as u32 + h as u32 > fb.height as u32 {
        bail!("VNC ZRLE rectangle out of bounds");
    }
    let total = w as usize * h as usize;
    let mut pos = 0usize;
    let next = |pos: &mut usize, n: usize| -> Result<&[u8]> {
        if *pos + n > plain.len() {
            bail!("VNC ZRLE data truncated");
        }
        let s = &plain[*pos..*pos + n];
        *pos += n;
        Ok(s)
    };
    let sub = *next(&mut pos, 1)?.first().unwrap();
    let mut pixels: Vec<[u8; 4]> = Vec::with_capacity(total);
    match sub {
        0 => {
            let data = next(&mut pos, total * CPIXEL_BYTES)?;
            for px in data.chunks_exact(CPIXEL_BYTES) {
                pixels.push(cpixel_to_rgba(px));
            }
        }
        1 => {
            let px = next(&mut pos, CPIXEL_BYTES)?;
            pixels.resize(total, cpixel_to_rgba(px));
        }
        2..=16 => {
            let n = sub as usize;
            let pal_bytes = next(&mut pos, n * CPIXEL_BYTES)?;
            let palette: Vec<[u8; 4]> = pal_bytes.chunks_exact(CPIXEL_BYTES).map(cpixel_to_rgba).collect();
            let bits = (usize::BITS - (n - 1).leading_zeros()) as usize;
            let row_bytes = (w as usize * bits + 7) / 8;
            let mut remaining = total;
            for _row in 0..h as usize {
                let row = next(&mut pos, row_bytes)?;
                let mut bit_pos = 0usize;
                for _col in 0..w as usize {
                    if remaining == 0 {
                        break;
                    }
                    let byte = row[bit_pos / 8];
                    let shift = 8 - bits - (bit_pos % 8);
                    let idx = ((byte >> shift) & ((1u16 << bits) - 1) as u8) as usize;
                    let colour = *palette.get(idx).context("VNC ZRLE palette index out of range")?;
                    pixels.push(colour);
                    bit_pos += bits;
                    remaining -= 1;
                }
            }
        }
        128 => {
            // Plain RLE
            let mut written = 0usize;
            while written < total {
                let px = next(&mut pos, CPIXEL_BYTES)?;
                let colour = cpixel_to_rgba(px);
                let mut run = 1usize;
                loop {
                    let b = next(&mut pos, 1)?[0];
                    run += b as usize;
                    if b != 255 {
                        break;
                    }
                }
                if written + run > total {
                    bail!("VNC ZRLE plain RLE run overflows rectangle");
                }
                pixels.resize(written + run, colour);
                written += run;
            }
        }
        129..=255 => {
            // Palette RLE
            let n = sub as usize - 128;
            let pal_bytes = next(&mut pos, n * CPIXEL_BYTES)?;
            let palette: Vec<[u8; 4]> = pal_bytes.chunks_exact(CPIXEL_BYTES).map(cpixel_to_rgba).collect();
            let mut written = 0usize;
            while written < total {
                let b = next(&mut pos, 1)?[0];
                let idx = (b & 0x7f) as usize;
                let mut run = 1usize;
                if b & 0x80 != 0 {
                    loop {
                        let rb = next(&mut pos, 1)?[0];
                        run += rb as usize;
                        if rb != 255 {
                            break;
                        }
                    }
                }
                let colour = *palette.get(idx).context("VNC ZRLE RLE palette index out of range")?;
                if written + run > total {
                    bail!("VNC ZRLE palette RLE run overflows rectangle");
                }
                pixels.resize(written + run, colour);
                written += run;
            }
        }
        other => bail!("unsupported VNC ZRLE subencoding {other}"),
    }
    // Write pixels into framebuffer row by row.
    let stride = fb.width as usize * 4;
    for (i, px) in pixels.iter().enumerate().take(total) {
        let row = i / w as usize;
        let col = i % w as usize;
        let d = (y as usize + row) * stride + (x as usize + col) * 4;
        fb.rgba[d..d + 4].copy_from_slice(px);
    }
    Ok(())
}

/// Read a ZRLE rectangle: 4-byte length, zlib payload (persistent stream).
pub fn read_zrle<S: Read>(
    stream: &mut S,
    fb: &mut FrameBuffer,
    x: u16,
    y: u16,
    w: u16,
    h: u16,
    dec: &mut VncDecoders,
) -> Result<()> {
    let len = read_u32(stream)? as usize;
    if len > 64 * 1024 * 1024 {
        bail!("VNC ZRLE rectangle too large ({len} bytes compressed)");
    }
    let mut comp = vec![0u8; len];
    read_exact(stream, &mut comp)?;
    let decomp = dec.zrle.get_or_insert_with(|| Decompress::new(true));
    let max_out = w as usize * h as usize * 4 + 1024;
    let plain = zlib_decompress(decomp, &comp, max_out)?;
    apply_zrle_data(fb, x, y, w, h, &plain)
}

/// Read a Tight compact length: 1-3 bytes, little-endian 7-bit groups with
/// the high bit marking continuation (third byte contributes up to 8 bits).
fn read_compact_len<S: Read>(stream: &mut S) -> Result<usize> {
    let mut len = 0usize;
    for i in 0..3 {
        let b = read_u8(stream)?;
        let mask = if i == 2 { 0xff } else { 0x7f };
        len |= ((b & mask) as usize) << (7 * i);
        if b & 0x80 == 0 {
            return Ok(len);
        }
    }
    bail!("VNC Tight length uses more than 3 bytes")
}

const TIGHT_MIN_TO_COMPRESS: usize = 12;
const TIGHT_EXPLICIT_FILTER: u8 = 0x04;
const TIGHT_FILL: u8 = 0x08;
const TIGHT_JPEG: u8 = 0x09;

fn tight_truecolor_to_rgba(rgb: &[u8], w: usize, h: usize) -> Result<Vec<u8>> {
    if rgb.len() < w * h * 3 {
        bail!("VNC Tight truecolour data truncated: need {} bytes, got {}", w * h * 3, rgb.len());
    }
    let mut out = vec![0u8; w * h * 4];
    for (i, px) in rgb.chunks_exact(3).take(w * h).enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&[px[0], px[1], px[2], 255]);
    }
    Ok(out)
}

/// Undo Tight's gradient filter for 24-bit truecolour data, returning RGB.
fn tight_ungradient(rgb: &[u8], w: usize, h: usize) -> Result<Vec<u8>> {
    if rgb.len() < w * h * 3 {
        bail!("VNC Tight gradient data truncated: need {} bytes, got {}", w * h * 3, rgb.len());
    }
    let mut out = vec![0u8; w * h * 3];
    let mut prev = vec![0u8; w * 3];
    let mut cur = vec![0u8; w * 3];
    for y in 0..h {
        for x in 0..w {
            let src = &rgb[(y * w + x) * 3..(y * w + x) * 3 + 3];
            let mut pix = [0u8; 3];
            if x == 0 {
                for c in 0..3 {
                    pix[c] = src[c].wrapping_add(prev[c]);
                    cur[c] = pix[c];
                }
            } else {
                for c in 0..3 {
                    let est = prev[x * 3 + c] as i32 + cur[(x - 1) * 3 + c] as i32 - prev[(x - 1) * 3 + c] as i32;
                    let est = est.clamp(0, 255) as u8;
                    pix[c] = src[c].wrapping_add(est);
                    cur[x * 3 + c] = pix[c];
                }
            }
            out[(y * w + x) * 3..(y * w + x) * 3 + 3].copy_from_slice(&pix);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    Ok(out)
}

fn decode_tight_jpeg(data: &[u8]) -> Result<(usize, usize, Vec<u8>)> {
    use zune_jpeg::JpegDecoder;
    use zune_jpeg::zune_core::bytestream::ZCursor;
    use zune_jpeg::zune_core::colorspace::ColorSpace;
    use zune_jpeg::zune_core::options::DecoderOptions;
    let options = DecoderOptions::default().jpeg_set_out_colorspace(ColorSpace::RGB);
    let mut decoder = JpegDecoder::new_with_options(ZCursor::new(data), options);
    let pixels = decoder.decode().map_err(|e| anyhow::anyhow!("VNC Tight JPEG decode failed: {e}"))?;
    let (jw, jh) = decoder
        .output_dimensions()
        .context("VNC Tight JPEG has no dimensions")?;
    Ok((jw, jh, pixels))
}

/// Read a Tight-encoded rectangle per the RFB Tight encoding: the control
/// byte's low nibble resets zlib streams 0-3, the high nibble selects the
/// subencoding (0 copy, 4 explicit filter, 8 fill, 9 JPEG). Explicit filters
/// are copy (0), palette (1) and gradient (2); payloads of at least 12 bytes
/// are prefixed with a compact length and inflated from stream `sub & 3`.
/// Truecolour data is RGB triples.
pub fn read_tight<S: Read>(
    stream: &mut S,
    fb: &mut FrameBuffer,
    x: u16,
    y: u16,
    w: u16,
    h: u16,
    dec: &mut VncDecoders,
) -> Result<()> {
    if x as u32 + w as u32 > fb.width as u32 || y as u32 + h as u32 > fb.height as u32 {
        bail!("VNC Tight rectangle out of bounds");
    }
    let ctrl = read_u8(stream)?;
    for (i, slot) in dec.tight.iter_mut().enumerate() {
        if ctrl & (1 << i) != 0 {
            *slot = None;
        }
    }
    let sub = ctrl >> 4;
    let w_us = w as usize;
    let h_us = h as usize;
    if sub == TIGHT_FILL {
        let mut rgb = [0u8; 3];
        read_exact(stream, &mut rgb)?;
        return fill_rect(fb, x as usize, y as usize, w_us, h_us, [rgb[0], rgb[1], rgb[2], 255]);
    }
    if sub == TIGHT_JPEG {
        let len = read_compact_len(stream)?;
        if len > 64 * 1024 * 1024 {
            bail!("VNC Tight JPEG rectangle too large ({len} bytes)");
        }
        let mut jpg = vec![0u8; len];
        read_exact(stream, &mut jpg)?;
        let (jw, jh, rgb) = decode_tight_jpeg(&jpg)?;
        if jw < w_us || jh < h_us {
            bail!("VNC Tight JPEG is {jw}x{jh}, smaller than rectangle {w_us}x{h_us}");
        }
        let rgba = tight_truecolor_to_rgba(&rgb, jw, jh)?;
        let stride = jw * 4;
        let mut crop = Vec::with_capacity(w_us * h_us * 4);
        for row in 0..h_us {
            crop.extend_from_slice(&rgba[row * stride..row * stride + w_us * 4]);
        }
        return fb.apply_rgba(x, y, w, h, &crop);
    }
    if sub != 0 && sub & TIGHT_EXPLICIT_FILTER == 0 {
        bail!("unsupported VNC Tight subencoding {sub}");
    }

    let mut palette: Option<Vec<[u8; 4]>> = None;
    let mut gradient = false;
    if sub & TIGHT_EXPLICIT_FILTER != 0 {
        let filter = read_u8(stream)?;
        match filter {
            0 => {}
            1 => {
                let pal_size = read_u8(stream)? as usize + 1;
                let mut rgb = vec![0u8; pal_size * 3];
                read_exact(stream, &mut rgb)?;
                let entries = rgb
                    .chunks_exact(3)
                    .map(|c| [c[0], c[1], c[2], 255])
                    .collect::<Vec<_>>();
                palette = Some(entries);
            }
            2 => gradient = true,
            other => bail!("unsupported VNC Tight filter {other}"),
        }
    }

    let row_size = match &palette {
        Some(p) if p.len() <= 2 => (w_us + 7) / 8,
        Some(_) => w_us,
        None => w_us * 3,
    };
    let data_size = h_us * row_size;
    let plain: Vec<u8> = if data_size < TIGHT_MIN_TO_COMPRESS {
        let mut raw = vec![0u8; data_size];
        read_exact(stream, &mut raw)?;
        raw
    } else {
        let len = read_compact_len(stream)?;
        if len > 64 * 1024 * 1024 {
            bail!("VNC Tight rectangle too large ({len} bytes compressed)");
        }
        let mut comp = vec![0u8; len];
        read_exact(stream, &mut comp)?;
        let stream_id = (sub & 0x03) as usize;
        let decomp = dec.tight[stream_id].get_or_insert_with(|| Decompress::new(true));
        let out = zlib_decompress(decomp, &comp, data_size + 1024)?;
        if out.len() < data_size {
            bail!("VNC Tight stream produced {} bytes, expected {}", out.len(), data_size);
        }
        out
    };

    let rgba = if let Some(pal) = &palette {
        let mut out = vec![0u8; w_us * h_us * 4];
        for row in 0..h_us {
            for col in 0..w_us {
                let idx = if pal.len() <= 2 {
                    let byte = plain[row * row_size + col / 8];
                    ((byte >> (7 - col % 8)) & 1) as usize
                } else {
                    plain[row * row_size + col] as usize
                };
                let colour = *pal.get(idx).context("VNC Tight palette index out of range")?;
                let d = (row * w_us + col) * 4;
                out[d..d + 4].copy_from_slice(&colour);
            }
        }
        out
    } else if gradient {
        tight_truecolor_to_rgba(&tight_ungradient(&plain, w_us, h_us)?, w_us, h_us)?
    } else {
        tight_truecolor_to_rgba(&plain, w_us, h_us)?
    };
    fb.apply_rgba(x, y, w, h, &rgba)
}

/// TLS wrapper around a VNC socket (used by VeNCrypt X.509 subtypes).
struct TlsStream {
    conn: rustls::ClientConnection,
    sock: TcpStream,
}

/// Certificate verifier for VeNCrypt X.509 subtypes: VNC servers typically use
/// self-signed certificates, so the chain and hostname are not validated (the
/// same trust model as a VNC viewer's "accept certificate" prompt). Handshake
/// signatures are still verified against the presented certificate key.
#[derive(Debug)]
struct AcceptAnyServerCert(std::sync::Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

impl TlsStream {
    fn handshake(mut sock: TcpStream, host: &str) -> Result<Self> {
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .context("configuring TLS protocol versions")?
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAnyServerCert(provider)))
            .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| anyhow::anyhow!("invalid TLS server name '{host}': {e}"))?;
        let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(config), server_name)
            .map_err(|e| anyhow::anyhow!("TLS client init failed: {e}"))?;
        loop {
            while conn.wants_write() {
                conn.write_tls(&mut sock).context("TLS handshake write")?;
            }
            if !conn.is_handshaking() {
                break;
            }
            let n = conn.read_tls(&mut sock).context("TLS handshake read")?;
            if n == 0 {
                bail!("TLS handshake failed: server closed the connection");
            }
            conn.process_new_packets()
                .map_err(|e| anyhow::anyhow!("TLS handshake failed: {e}"))?;
        }
        let mut tls = Self { conn, sock };
        tls.flush_tls().context("TLS handshake flush")?;
        Ok(tls)
    }

    fn flush_tls(&mut self) -> std::io::Result<()> {
        while self.conn.wants_write() {
            self.conn.write_tls(&mut self.sock)?;
        }
        self.sock.flush()
    }
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::ErrorKind;
        loop {
            match self.conn.reader().read(buf) {
                Ok(0) => return Ok(0),
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) => return Err(e),
            }
            let n = self.conn.read_tls(&mut self.sock)?;
            if n == 0 {
                return Ok(0);
            }
            self.conn.process_new_packets().map_err(|e| {
                std::io::Error::new(ErrorKind::InvalidData, format!("TLS protocol error: {e}"))
            })?;
            self.flush_tls()?;
        }
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.conn.writer().write(buf)?;
        self.flush_tls()?;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.conn.writer().flush()?;
        self.flush_tls()
    }
}

/// A VNC transport: plain TCP or TLS (inside VeNCrypt).
enum VncStream {
    Plain(TcpStream),
    Tls(Box<TlsStream>),
    Closed,
}

impl VncStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) {
        let sock = match self {
            VncStream::Plain(s) => s,
            VncStream::Tls(t) => &t.sock,
            VncStream::Closed => return,
        };
        let _ = sock.set_read_timeout(timeout);
    }

    fn upgrade_tls(&mut self, host: &str) -> Result<()> {
        let current = std::mem::replace(self, VncStream::Closed);
        match current {
            VncStream::Plain(sock) => {
                let tls = TlsStream::handshake(sock, host)?;
                *self = VncStream::Tls(Box::new(tls));
                Ok(())
            }
            other => {
                *self = other;
                bail!("VNC connection is already encrypted");
            }
        }
    }
}

impl Read for VncStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            VncStream::Plain(s) => s.read(buf),
            VncStream::Tls(t) => t.read(buf),
            VncStream::Closed => Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "VNC stream closed")),
        }
    }
}

impl Write for VncStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            VncStream::Plain(s) => s.write(buf),
            VncStream::Tls(t) => t.write(buf),
            VncStream::Closed => Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "VNC stream closed")),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            VncStream::Plain(s) => s.flush(),
            VncStream::Tls(t) => t.flush(),
            VncStream::Closed => Ok(()),
        }
    }
}

/// Perform the VeNCrypt (security type 19) negotiation and TLS upgrade.
/// Supports the X.509 subtypes X509Vnc (261: TLS + VNC auth) and X509Plain
/// (262: TLS + username/password). Anonymous TLS subtypes (257-259) are
/// rejected because rustls does not implement anonymous cipher suites.
fn vencrypt_negotiate(
    stream: &mut VncStream,
    host: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<()> {
    const SUBTYPE_X509_VNC: u32 = VENCRYPT_X509_VNC;
    const SUBTYPE_X509_PLAIN: u32 = VENCRYPT_X509_PLAIN;
    let mut ver = [0u8; 2];
    read_exact(stream, &mut ver)?;
    if ver[0] != 0 || ver[1] < 2 {
        bail!("unsupported VeNCrypt version {}.{} (need 0.2)", ver[0], ver[1]);
    }
    stream.write_all(&[0, 2])?;
    stream.flush()?;
    if read_u8(stream)? != 0 {
        bail!("VeNCrypt server rejected client version 0.2");
    }
    let count = read_u8(stream)? as usize;
    if count == 0 {
        bail!("VeNCrypt server offered no subtypes");
    }
    let mut raw = vec![0u8; count * 4];
    read_exact(stream, &mut raw)?;
    let subtypes: Vec<u32> = raw
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let prefs: &[u32] = if password.is_some() {
        &[SUBTYPE_X509_VNC, SUBTYPE_X509_PLAIN]
    } else {
        &[SUBTYPE_X509_PLAIN, SUBTYPE_X509_VNC]
    };
    let chosen = prefs.iter().copied().find(|s| subtypes.contains(s)).with_context(|| {
        format!(
            "VeNCrypt server offered no supported subtype (offered {subtypes:?}); \
             supported: X509Vnc={SUBTYPE_X509_VNC}, X509Plain={SUBTYPE_X509_PLAIN} \
             (anonymous TLS subtypes 257-259 are not supported)"
        )
    })?;
    stream.write_all(&chosen.to_be_bytes())?;
    stream.flush()?;
    if read_u8(stream)? == 0 {
        bail!("VeNCrypt server failed to initialize TLS session");
    }
    stream.upgrade_tls(host).context("VeNCrypt TLS handshake")?;
    match chosen {
        SUBTYPE_X509_VNC => {
            let pw = password.context("VeNCrypt X509Vnc requires a password")?;
            let mut challenge = [0u8; 16];
            read_exact(stream, &mut challenge)?;
            let response = vnc_auth_response(pw, &challenge);
            stream.write_all(&response)?;
            stream.flush()?;
        }
        SUBTYPE_X509_PLAIN => {
            let user = username.unwrap_or("");
            let pw = password.unwrap_or("");
            let mut msg = Vec::with_capacity(8 + user.len() + pw.len());
            msg.extend_from_slice(&(user.len() as u32).to_be_bytes());
            msg.extend_from_slice(&(pw.len() as u32).to_be_bytes());
            msg.extend_from_slice(user.as_bytes());
            msg.extend_from_slice(pw.as_bytes());
            stream.write_all(&msg)?;
            stream.flush()?;
        }
        other => bail!("unsupported VeNCrypt subtype {other}"),
    }
    Ok(())
}

/// Perform the RFB handshake up to and including ServerInit. When the server
/// offers VeNCrypt and a password (or no cleartext option) is available, the
/// connection is upgraded to TLS via VeNCrypt before authentication.
fn client_handshake(
    stream: &mut VncStream,
    host: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<RfbHandshake> {
    let mut version_buf = [0u8; 12];
    read_exact(stream, &mut version_buf)?;
    let version = std::str::from_utf8(&version_buf)
        .context("invalid RFB version banner")?
        .trim()
        .to_string();
    let minor: u32 = version
        .strip_prefix("RFB 003.")
        .and_then(|m| m.parse().ok())
        .with_context(|| format!("unsupported RFB version banner '{version}'"))?;

    stream.write_all(b"RFB 003.008\n")?;

    let vencrypt_disabled = std::env::var("RTERM_VNC_NO_VENCRYPT").map(|v| v == "1").unwrap_or(false);
    let (security, needs_result) = if minor <= 3 {
        let sec = read_u32(stream)? as u8;
        if sec == 0 {
            let reason = read_reason(stream)?;
            bail!("VNC server rejected connection: {reason}");
        }
        (sec, false)
    } else {
        let count = read_u8(stream)?;
        if count == 0 {
            let reason = read_reason(stream)?;
            bail!("VNC server refused connection: {reason}");
        }
        let mut offered = vec![0u8; count as usize];
        read_exact(stream, &mut offered)?;
        let vencrypt_ok = !vencrypt_disabled && offered.contains(&SEC_VENCRYPT);
        let chosen = if password.is_some() && vencrypt_ok {
            SEC_VENCRYPT
        } else if password.is_some() && offered.contains(&SEC_VNC_AUTH) {
            SEC_VNC_AUTH
        } else if offered.contains(&SEC_NONE) {
            SEC_NONE
        } else if vencrypt_ok {
            SEC_VENCRYPT
        } else if offered.contains(&SEC_VNC_AUTH) {
            bail!("VNC server requires VNC Auth password (types offered: {offered:?})");
        } else {
            bail!("VNC server offered no supported security type (types: {offered:?})");
        };
        stream.write_all(&[chosen])?;
        (chosen, true)
    };

    if security == SEC_VENCRYPT {
        vencrypt_negotiate(stream, host, username, password)?;
    } else if security == SEC_VNC_AUTH {
        let pw = password.context("VNC server requested VNC Auth but no password was provided")?;
        let mut challenge = [0u8; 16];
        read_exact(stream, &mut challenge)?;
        let response = vnc_auth_response(pw, &challenge);
        stream.write_all(&response)?;
        stream.flush()?;
    } else if security != SEC_NONE {
        bail!("unsupported VNC security type {security}");
    }

    if needs_result {
        let result = read_u32(stream)?;
        if result != 0 {
            let reason = if security == SEC_NONE { String::new() } else { read_reason(stream).unwrap_or_default() };
            bail!("VNC authentication failed: {reason}");
        }
    }

    // ClientInit: shared flag = 1
    stream.write_all(&[1])?;
    stream.flush()?;

    // ServerInit
    let width = read_u16(stream)?;
    let height = read_u16(stream)?;
    let mut pf = [0u8; 16];
    read_exact(stream, &mut pf)?;
    let name_len = read_u32(stream)? as usize;
    if name_len > 1 << 20 {
        bail!("VNC desktop name too long");
    }
    let mut name_buf = vec![0u8; name_len];
    read_exact(stream, &mut name_buf)?;
    let name = String::from_utf8_lossy(&name_buf).into_owned();
    Ok(RfbHandshake { width, height, name, security })
}

/// Connect to a VNC server and complete the RFB handshake (including TLS when
/// VeNCrypt is used). The returned stream is ready for client messages.
fn connect_vnc(
    host: &str,
    port: u16,
    username: Option<&str>,
    password: Option<&str>,
    timeout: Duration,
) -> Result<(VncStream, RfbHandshake)> {
    let tcp = connect_tcp(host, port, timeout)?;
    let mut stream = VncStream::Plain(tcp);
    let info = client_handshake(&mut stream, host, username, password)?;
    Ok((stream, info))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VncEvent {
    Resize { width: u16, height: u16 },
    Update { x: u16, y: u16, w: u16, h: u16, rgba: Vec<u8> },
    Bell,
    Clipboard(String),
    Closed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VncInput {
    Pointer { mask: u8, x: u16, y: u16 },
    Key { down: bool, keysym: u32 },
    RequestUpdate { incremental: bool, x: u16, y: u16, w: u16, h: u16 },
}

/// Read one server-to-client message, applying framebuffer changes.
/// Returns events describing what changed (at most one Update for the dirty
/// bounding box of a FramebufferUpdate).
pub fn read_server_message<S: Read>(
    stream: &mut S,
    fb: &mut FrameBuffer,
    dec: &mut VncDecoders,
) -> Result<Vec<VncEvent>> {
    let msg_type = read_u8(stream)?;
    let mut events = Vec::new();
    match msg_type {
        0 => {
            let _pad = read_u8(stream)?;
            let rects = read_u16(stream)?;
            let mut min_x = u16::MAX;
            let mut min_y = u16::MAX;
            let mut max_x = 0u32;
            let mut max_y = 0u32;
            let mut resized = None;
            for _ in 0..rects {
                let x = read_u16(stream)?;
                let y = read_u16(stream)?;
                let w = read_u16(stream)?;
                let h = read_u16(stream)?;
                let enc = read_u32(stream)? as i32;
                match enc {
                    ENC_RAW => {
                        let len = w as usize * h as usize * 4;
                        if len > 64 * 1024 * 1024 {
                            bail!("VNC raw rectangle too large");
                        }
                        let mut buf = vec![0u8; len];
                        read_exact(stream, &mut buf)?;
                        fb.apply_raw(x, y, w, h, &buf)?;
                        min_x = min_x.min(x);
                        min_y = min_y.min(y);
                        max_x = max_x.max(x as u32 + w as u32);
                        max_y = max_y.max(y as u32 + h as u32);
                    }
                    ENC_COPY_RECT => {
                        let src_x = read_u16(stream)?;
                        let src_y = read_u16(stream)?;
                        fb.apply_copy_rect(x, y, w, h, src_x, src_y)?;
                        min_x = min_x.min(x);
                        min_y = min_y.min(y);
                        max_x = max_x.max(x as u32 + w as u32);
                        max_y = max_y.max(y as u32 + h as u32);
                    }
                    ENC_HEXTILE => {
                        read_hextile(stream, fb, x, y, w, h)?;
                        min_x = min_x.min(x);
                        min_y = min_y.min(y);
                        max_x = max_x.max(x as u32 + w as u32);
                        max_y = max_y.max(y as u32 + h as u32);
                    }
                    ENC_ZRLE => {
                        read_zrle(stream, fb, x, y, w, h, dec)?;
                        min_x = min_x.min(x);
                        min_y = min_y.min(y);
                        max_x = max_x.max(x as u32 + w as u32);
                        max_y = max_y.max(y as u32 + h as u32);
                    }
                    ENC_TIGHT => {
                        read_tight(stream, fb, x, y, w, h, dec)?;
                        min_x = min_x.min(x);
                        min_y = min_y.min(y);
                        max_x = max_x.max(x as u32 + w as u32);
                        max_y = max_y.max(y as u32 + h as u32);
                    }
                    ENC_DESKTOP_SIZE => {
                        fb.resize(w, h);
                        resized = Some((w, h));
                        min_x = 0;
                        min_y = 0;
                        max_x = w as u32;
                        max_y = h as u32;
                    }
                    ENC_LAST_RECT => break,
                    other => bail!("unsupported VNC encoding {other}"),
                }
            }
            if let Some((w, h)) = resized {
                events.push(VncEvent::Resize { width: w, height: h });
            }
            if min_x != u16::MAX && max_x > min_x as u32 && max_y > min_y as u32 {
                let w = (max_x - min_x as u32) as u16;
                let h = (max_y - min_y as u32) as u16;
                let rgba = fb.crop_rgba(min_x, min_y, w, h);
                events.push(VncEvent::Update { x: min_x, y: min_y, w, h, rgba });
            }
        }
        1 => {
            // SetColourMapEntries
            let _pad = read_u8(stream)?;
            let _first = read_u16(stream)?;
            let count = read_u16(stream)?;
            let mut skip = vec![0u8; count as usize * 6];
            read_exact(stream, &mut skip)?;
        }
        2 => events.push(VncEvent::Bell),
        3 => {
            // ServerCutText
            let mut pad = [0u8; 3];
            read_exact(stream, &mut pad)?;
            let len = read_u32(stream)? as usize;
            if len > 16 * 1024 * 1024 {
                bail!("VNC clipboard text too large");
            }
            let mut buf = vec![0u8; len];
            read_exact(stream, &mut buf)?;
            events.push(VncEvent::Clipboard(String::from_utf8_lossy(&buf).into_owned()));
        }
        other => bail!("unsupported VNC server message type {other}"),
    }
    Ok(events)
}

fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("resolving {host}:{port}"))?
        .collect();
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
                return Ok(s);
            }
            Err(e) => last = Some(e),
        }
    }
    bail!(
        "connecting to {host}:{port}: {}",
        last.map(|e| e.to_string()).unwrap_or_else(|| "no address".into())
    )
}

pub struct VncSession {
    pub events: mpsc::UnboundedReceiver<VncEvent>,
    pub input: mpsc::UnboundedSender<VncInput>,
    pub info: RfbHandshake,
}

/// Connect and start a background reader thread for GUI use. Pointer/key
/// events are queued through `input` and written to the server between reads,
/// which lets the same loop drive both plain TCP and TLS transports.
pub fn spawn(
    host: &str,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    timeout: Duration,
) -> Result<VncSession> {
    let (mut stream, info) = connect_vnc(host, port, username.as_deref(), password.as_deref(), timeout)?;
    stream.write_all(&set_pixel_format_msg())?;
    stream.write_all(&set_encodings_msg())?;
    stream.write_all(&fb_update_request(false, 0, 0, info.width, info.height))?;
    stream.flush()?;
    // Short read timeout so pending input can be forwarded while idle.
    stream.set_read_timeout(Some(Duration::from_millis(20)));

    let (ev_tx, ev_rx) = mpsc::unbounded_channel::<VncEvent>();
    let (in_tx, in_rx) = mpsc::unbounded_channel::<VncInput>();

    std::thread::spawn(move || {
        struct PollReader<'a> {
            stream: &'a mut VncStream,
            in_rx: &'a mut mpsc::UnboundedReceiver<VncInput>,
        }
        impl PollReader<'_> {
            fn pump_inputs(&mut self) -> std::io::Result<()> {
                while let Ok(msg) = self.in_rx.try_recv() {
                    let bytes: Vec<u8> = match msg {
                        VncInput::Pointer { mask, x, y } => pointer_event(mask, x, y).to_vec(),
                        VncInput::Key { down, keysym } => key_event(down, keysym).to_vec(),
                        VncInput::RequestUpdate { incremental, x, y, w, h } => {
                            fb_update_request(incremental, x, y, w, h).to_vec()
                        }
                    };
                    self.stream.write_all(&bytes)?;
                    self.stream.flush()?;
                }
                Ok(())
            }
        }
        impl Read for PollReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                loop {
                    self.pump_inputs()?;
                    match self.stream.read(buf) {
                        Ok(n) => return Ok(n),
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::TimedOut
                                    | std::io::ErrorKind::Interrupted
                            ) =>
                        {
                            continue
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }

        let mut fb = FrameBuffer::new(info.width, info.height);
        let mut dec = VncDecoders::default();
        let mut first = true;
        let mut in_rx = in_rx;
        loop {
            let result = {
                let mut reader = PollReader { stream: &mut stream, in_rx: &mut in_rx };
                read_server_message(&mut reader, &mut fb, &mut dec)
            };
            match result {
                Ok(events) => {
                    let mut had_update = false;
                    for ev in events {
                        if matches!(ev, VncEvent::Update { .. }) {
                            had_update = true;
                        }
                        if ev_tx.send(ev).is_err() {
                            return;
                        }
                    }
                    if had_update || first {
                        first = false;
                        let req = fb_update_request(true, 0, 0, fb.width, fb.height);
                        if stream.write_all(&req).is_err() || stream.flush().is_err() {
                            let _ = ev_tx.send(VncEvent::Closed("VNC write failed".into()));
                            return;
                        }
                    }
                }
                Err(e) => {
                    let _ = ev_tx.send(VncEvent::Closed(format!("{e:#}")));
                    return;
                }
            }
        }
    });

    Ok(VncSession { events: ev_rx, input: in_tx, info })
}

#[derive(Debug, Clone)]
pub struct VncScreenshot {
    pub info: RfbHandshake,
    pub framebuffer: FrameBuffer,
}

/// Connect, request a full update, and capture the first framebuffer as RGBA.
pub fn capture_screenshot(
    host: &str,
    port: u16,
    username: Option<&str>,
    password: Option<&str>,
    timeout: Duration,
) -> Result<VncScreenshot> {
    let (mut stream, info) = connect_vnc(host, port, username, password, timeout)?;
    stream.write_all(&set_pixel_format_msg())?;
    stream.write_all(&set_encodings_msg())?;
    stream.write_all(&fb_update_request(false, 0, 0, info.width, info.height))?;
    stream.flush()?;

    let mut fb = FrameBuffer::new(info.width, info.height);
    let mut dec = VncDecoders::default();
    let mut got_update = false;
    for _ in 0..64 {
        for ev in read_server_message(&mut stream, &mut fb, &mut dec)? {
            if let VncEvent::Update { .. } = ev {
                got_update = true;
            }
        }
        if got_update {
            break;
        }
    }
    if !got_update {
        bail!("VNC server sent no framebuffer update");
    }
    Ok(VncScreenshot { info, framebuffer: fb })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn des_response_matches_standard_vector() {
        // Primitive check: classic DES-ECB vector.
        let key: [u8; 8] = [0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1];
        let cipher = des::Des::new(&key.into());
        let mut block = Block::<des::Des>::default();
        block.copy_from_slice(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]);
        cipher.encrypt_block(&mut block);
        assert_eq!(&block[..], &[0x85, 0xE8, 0x13, 0x54, 0x0F, 0x0A, 0xB4, 0x05]);

        // VNC convention: key bytes are the password's first 8 bytes, bit-reversed
        // per byte, zero padded; both 8-byte challenge halves are encrypted in ECB.
        let password = "password";
        let challenge = [0x01u8, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let mut expected_key = [0u8; 8];
        for (i, b) in password.as_bytes().iter().enumerate() {
            expected_key[i] = b.reverse_bits();
        }
        let cipher = des::Des::new(&expected_key.into());
        let mut expected = [0u8; 16];
        for (i, chunk) in challenge.chunks_exact(8).enumerate() {
            let mut block = Block::<des::Des>::default();
            block.copy_from_slice(chunk);
            cipher.encrypt_block(&mut block);
            expected[i * 8..i * 8 + 8].copy_from_slice(&block);
        }
        let resp = vnc_auth_response(password, &challenge);
        assert_eq!(resp, expected);
        // Passwords longer than 8 bytes are truncated; shorter ones zero-padded.
        assert_eq!(vnc_auth_response("passwordEXTRA", &challenge), expected);
        assert_eq!(
            vnc_auth_response("pass", &[0u8; 16]),
            vnc_auth_response("pass\0\0\0\0", &[0u8; 16])
        );
    }

    #[test]
    fn framebuffer_raw_and_copyrect() {
        let mut fb = FrameBuffer::new(2, 2);
        // 2x2 BGRX: red, green, blue, white
        let raw = [
            0, 0, 255, 0, 0, 255, 0, 0, 255, 0, 0, 0, 255, 255, 255, 0,
        ];
        fb.apply_raw(0, 0, 2, 2, &raw).unwrap();
        assert_eq!(&fb.rgba[0..4], &[255, 0, 0, 255]);
        assert_eq!(&fb.rgba[4..8], &[0, 255, 0, 255]);
        assert_eq!(&fb.rgba[8..12], &[0, 0, 255, 255]);
        assert_eq!(&fb.rgba[12..16], &[255, 255, 255, 255]);

        fb.apply_copy_rect(1, 1, 1, 1, 0, 0).unwrap();
        assert_eq!(&fb.rgba[12..16], &[255, 0, 0, 255]);
        assert!(fb.apply_raw(1, 1, 2, 2, &raw).is_err());

        let crop = fb.crop_rgba(0, 1, 2, 1);
        assert_eq!(&crop[0..4], &[0, 0, 255, 255]);
        assert_eq!(&crop[4..8], &[255, 0, 0, 255]);
        let ppm = fb.to_ppm();
        assert!(ppm.starts_with(b"P6\n2 2\n255\n"));
    }

    fn read_client_bytes(stream: &mut TcpStream, n: usize) {
        let mut buf = vec![0u8; n];
        stream.read_exact(&mut buf).unwrap();
    }

    fn run_mock_server(vnc_auth: bool, password: &str) -> (std::net::SocketAddr, std::thread::JoinHandle<FrameBuffer>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let password = password.to_string();
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.write_all(b"RFB 003.008\n").unwrap();
            let mut ver = [0u8; 12];
            s.read_exact(&mut ver).unwrap();
            assert_eq!(&ver, b"RFB 003.008\n");
            if vnc_auth {
                s.write_all(&[1, SEC_VNC_AUTH]).unwrap();
                let chosen = read_u8(&mut s).unwrap();
                assert_eq!(chosen, SEC_VNC_AUTH);
                let challenge: [u8; 16] = *b"0123456789abcdef";
                s.write_all(&challenge).unwrap();
                let mut resp = [0u8; 16];
                s.read_exact(&mut resp).unwrap();
                assert_eq!(resp, vnc_auth_response(&password, &challenge));
                s.write_all(&0u32.to_be_bytes()).unwrap();
            } else {
                s.write_all(&[1, SEC_NONE]).unwrap();
                let chosen = read_u8(&mut s).unwrap();
                assert_eq!(chosen, SEC_NONE);
                s.write_all(&0u32.to_be_bytes()).unwrap();
            }
            let shared = read_u8(&mut s).unwrap();
            assert_eq!(shared, 1);
            // ServerInit: 2x1, pixel format placeholder, name "mock"
            s.write_all(&2u16.to_be_bytes()).unwrap();
            s.write_all(&1u16.to_be_bytes()).unwrap();
            s.write_all(&[0u8; 16]).unwrap();
            s.write_all(&4u32.to_be_bytes()).unwrap();
            s.write_all(b"mock").unwrap();

            // SetPixelFormat (20) + SetEncodings (4 + 3*4) + FBUpdateRequest (10)
            read_client_bytes(&mut s, 20);
            let mut enc_hdr = [0u8; 4];
            s.read_exact(&mut enc_hdr).unwrap();
            assert_eq!(enc_hdr[0], 2);
            let count = u16::from_be_bytes([enc_hdr[2], enc_hdr[3]]);
            read_client_bytes(&mut s, count as usize * 4);
            let mut req = [0u8; 10];
            s.read_exact(&mut req).unwrap();
            assert_eq!(req[0], 3);
            assert_eq!(req[1], 0);

            // FramebufferUpdate: 1 rect Raw 2x1 (BGRX: blue, green)
            let mut msg = Vec::new();
            msg.push(0); // FramebufferUpdate
            msg.push(0); // padding
            msg.extend_from_slice(&1u16.to_be_bytes());
            for v in [0u16, 0, 2, 1] {
                msg.extend_from_slice(&v.to_be_bytes());
            }
            msg.extend_from_slice(&ENC_RAW.to_be_bytes());
            msg.extend_from_slice(&[255, 0, 0, 0, 0, 255, 0, 0]);
            s.write_all(&msg).unwrap();
            s.flush().unwrap();
            std::thread::sleep(Duration::from_millis(50));
            FrameBuffer::new(2, 1)
        });
        (addr, handle)
    }

    #[test]
    fn screenshot_with_security_none() {
        let (addr, server) = run_mock_server(false, "");
        let shot = capture_screenshot(&addr.ip().to_string(), addr.port(), None, None, Duration::from_secs(3)).unwrap();
        assert_eq!(shot.info.width, 2);
        assert_eq!(shot.info.height, 1);
        assert_eq!(shot.info.name, "mock");
        assert_eq!(shot.info.security, SEC_NONE);
        assert_eq!(&shot.framebuffer.rgba[0..4], &[0, 0, 255, 255]);
        assert_eq!(&shot.framebuffer.rgba[4..8], &[0, 255, 0, 255]);
        let _ = server.join().unwrap();
    }

    #[test]
    fn screenshot_with_vnc_auth() {
        let (addr, server) = run_mock_server(true, "s3cret");
        let shot = capture_screenshot(
            &addr.ip().to_string(),
            addr.port(),
            None,
            Some("s3cret"),
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(shot.info.security, SEC_VNC_AUTH);
        assert_eq!(&shot.framebuffer.rgba[0..4], &[0, 0, 255, 255]);
        let _ = server.join().unwrap();
    }

    fn server_tls_config() -> std::sync::Arc<rustls::ServerConfig> {
        let cert = rustls::pki_types::CertificateDer::from(
            include_bytes!("../testdata/server_cert.der").to_vec(),
        );
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            include_bytes!("../testdata/server_key.der").to_vec(),
        ));
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        std::sync::Arc::new(cfg)
    }

    /// Mock VeNCrypt server. `mode` is "x509vnc", "x509plain" or "anon".
    fn run_mock_vencrypt_server(mode: &'static str) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.write_all(b"RFB 003.008\n").unwrap();
            let mut ver = [0u8; 12];
            s.read_exact(&mut ver).unwrap();
            s.write_all(&[1, SEC_VENCRYPT]).unwrap();
            assert_eq!(read_u8(&mut s).unwrap(), SEC_VENCRYPT);
            // VeNCrypt version exchange
            s.write_all(&[0, 2]).unwrap();
            let mut cv = [0u8; 2];
            s.read_exact(&mut cv).unwrap();
            assert_eq!(cv, [0, 2]);
            s.write_all(&[0]).unwrap();
            s.write_all(&[1]).unwrap();
            if mode == "anon" {
                s.write_all(&258u32.to_be_bytes()).unwrap();
                s.flush().unwrap();
                return;
            }
            let subtype = if mode == "x509vnc" { VENCRYPT_X509_VNC } else { VENCRYPT_X509_PLAIN };
            s.write_all(&subtype.to_be_bytes()).unwrap();
            let mut chosen = [0u8; 4];
            s.read_exact(&mut chosen).unwrap();
            assert_eq!(u32::from_be_bytes(chosen), subtype);
            s.write_all(&[1]).unwrap(); // TLS session ok
            s.flush().unwrap();

            let conn = rustls::ServerConnection::new(server_tls_config()).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, s);
            if mode == "x509vnc" {
                let challenge = *b"veNCrypt-test-16";
                tls.write_all(&challenge).unwrap();
                tls.flush().unwrap();
                let mut resp = [0u8; 16];
                tls.read_exact(&mut resp).unwrap();
                assert_eq!(resp, vnc_auth_response("tls-pass", &challenge));
            } else {
                let mut hdr = [0u8; 8];
                tls.read_exact(&mut hdr).unwrap();
                let ulen = u32::from_be_bytes(hdr[0..4].try_into().unwrap()) as usize;
                let plen = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize;
                let mut body = vec![0u8; ulen + plen];
                tls.read_exact(&mut body).unwrap();
                assert_eq!(&body[..ulen], b"alice");
                assert_eq!(&body[ulen..], b"pw123");
            }
            // SecurityResult OK, then ClientInit / ServerInit and a Raw update.
            tls.write_all(&0u32.to_be_bytes()).unwrap();
            tls.flush().unwrap();
            let mut shared = [0u8; 1];
            tls.read_exact(&mut shared).unwrap();
            assert_eq!(shared[0], 1);
            tls.write_all(&2u16.to_be_bytes()).unwrap();
            tls.write_all(&1u16.to_be_bytes()).unwrap();
            tls.write_all(&[0u8; 16]).unwrap();
            tls.write_all(&4u32.to_be_bytes()).unwrap();
            tls.write_all(b"mock").unwrap();
            let mut skip = [0u8; 20];
            tls.read_exact(&mut skip).unwrap();
            let mut enc_hdr = [0u8; 4];
            tls.read_exact(&mut enc_hdr).unwrap();
            assert_eq!(enc_hdr[0], 2);
            let count = u16::from_be_bytes([enc_hdr[2], enc_hdr[3]]) as usize;
            let mut enc = vec![0u8; count * 4];
            tls.read_exact(&mut enc).unwrap();
            let mut req = [0u8; 10];
            tls.read_exact(&mut req).unwrap();
            assert_eq!(req[0], 3);
            let mut msg = vec![0u8, 0];
            msg.extend_from_slice(&1u16.to_be_bytes());
            for v in [0u16, 0, 2, 1] {
                msg.extend_from_slice(&v.to_be_bytes());
            }
            msg.extend_from_slice(&ENC_RAW.to_be_bytes());
            msg.extend_from_slice(&[255, 0, 0, 0, 0, 255, 0, 0]);
            tls.write_all(&msg).unwrap();
            tls.flush().unwrap();
            std::thread::sleep(Duration::from_millis(50));
        });
        (addr, handle)
    }

    #[test]
    fn vencrypt_x509_vnc_screenshot() {
        let (addr, server) = run_mock_vencrypt_server("x509vnc");
        let shot = capture_screenshot(
            &addr.ip().to_string(),
            addr.port(),
            None,
            Some("tls-pass"),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(shot.info.security, SEC_VENCRYPT);
        assert_eq!(shot.info.name, "mock");
        assert_eq!(&shot.framebuffer.rgba[0..4], &[0, 0, 255, 255]);
        assert_eq!(&shot.framebuffer.rgba[4..8], &[0, 255, 0, 255]);
        server.join().unwrap();
    }

    #[test]
    fn vencrypt_x509_plain_screenshot() {
        let (addr, server) = run_mock_vencrypt_server("x509plain");
        let shot = capture_screenshot(
            &addr.ip().to_string(),
            addr.port(),
            Some("alice"),
            Some("pw123"),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(shot.info.security, SEC_VENCRYPT);
        assert_eq!(&shot.framebuffer.rgba[0..4], &[0, 0, 255, 255]);
        server.join().unwrap();
    }

    #[test]
    fn vencrypt_rejects_anonymous_only_subtypes() {
        let (addr, server) = run_mock_vencrypt_server("anon");
        let err = capture_screenshot(
            &addr.ip().to_string(),
            addr.port(),
            None,
            Some("pw"),
            Duration::from_secs(3),
        )
        .unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("anonymous"), "unexpected error: {text}");
        server.join().unwrap();
    }

    fn zlib_compress(data: &[u8]) -> Vec<u8> {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write as _;
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn hextile_tiles_raw_and_subrects() {
        let mut fb = FrameBuffer::new(17, 2);
        let mut bytes = Vec::new();
        // Tile 1: 16x2 Raw, every pixel red (BGRX [0,0,255,0]).
        bytes.push(1);
        for _ in 0..(16 * 2) {
            bytes.extend_from_slice(&[0, 0, 255, 0]);
        }
        // Tile 2: 1x2, background blue, one green 1x1 coloured subrect at (0,0).
        bytes.push(2 | 8 | 16);
        bytes.extend_from_slice(&[255, 0, 0, 0]); // bg = blue (BGRX)
        bytes.push(1);
        bytes.extend_from_slice(&[0, 255, 0, 0]); // subrect colour = green
        bytes.extend_from_slice(&[0, 0, 0, 0]); // x=0 y=0 w=1 h=1
        let mut s = &bytes[..];
        read_hextile(&mut s, &mut fb, 0, 0, 17, 2).unwrap();
        assert_eq!(&fb.rgba[0..4], &[255, 0, 0, 255]);
        assert_eq!(&fb.rgba[64..68], &[0, 255, 0, 255]); // (16,0)
        assert_eq!(&fb.rgba[132..136], &[0, 0, 255, 255]); // (16,1)
    }

    #[test]
    fn zrle_subencodings() {
        // Solid tile
        let mut fb = FrameBuffer::new(4, 2);
        let mut dec = VncDecoders::default();
        let comp = zlib_compress(&[1, 0, 0, 255]); // solid red
        let mut stream = (comp.len() as u32).to_be_bytes().to_vec();
        stream.extend_from_slice(&comp);
        read_zrle(&mut &stream[..], &mut fb, 0, 0, 4, 2, &mut dec).unwrap();
        for px in fb.rgba.chunks_exact(4) {
            assert_eq!(px, [255, 0, 0, 255]);
        }

        // Raw CPIXELs
        let mut raw = vec![0u8];
        for i in 0..8u8 {
            raw.extend_from_slice(&[0, 0, i]); // varying red channel
        }
        let mut dec = VncDecoders::default();
        let comp = zlib_compress(&raw);
        let mut stream = (comp.len() as u32).to_be_bytes().to_vec();
        stream.extend_from_slice(&comp);
        read_zrle(&mut &stream[..], &mut fb, 0, 0, 4, 2, &mut dec).unwrap();
        assert_eq!(&fb.rgba[0..4], &[0, 0, 0, 255]);
        assert_eq!(&fb.rgba[4..8], &[1, 0, 0, 255]);
        assert_eq!(&fb.rgba[28..32], &[7, 0, 0, 255]);

        // Packed palette: 2 colours (black, white), 1 bit per pixel, rows padded to bytes.
        let mut plain = vec![2u8];
        plain.extend_from_slice(&[0, 0, 0, 255, 255, 255]);
        plain.extend_from_slice(&[0b1010_0000, 0b1010_0000]);
        let mut dec = VncDecoders::default();
        let comp = zlib_compress(&plain);
        let mut stream = (comp.len() as u32).to_be_bytes().to_vec();
        stream.extend_from_slice(&comp);
        read_zrle(&mut &stream[..], &mut fb, 0, 0, 4, 2, &mut dec).unwrap();
        assert_eq!(&fb.rgba[0..4], &[255, 255, 255, 255]); // idx 1
        assert_eq!(&fb.rgba[4..8], &[0, 0, 0, 255]); // idx 0
        assert_eq!(&fb.rgba[8..12], &[255, 255, 255, 255]);
        assert_eq!(&fb.rgba[12..16], &[0, 0, 0, 255]);

        // Plain RLE: 5 red + 3 green
        let plain = [128u8, 0, 0, 255, 4, 0, 255, 0, 2];
        let mut dec = VncDecoders::default();
        let comp = zlib_compress(&plain);
        let mut stream = (comp.len() as u32).to_be_bytes().to_vec();
        stream.extend_from_slice(&comp);
        read_zrle(&mut &stream[..], &mut fb, 0, 0, 4, 2, &mut dec).unwrap();
        assert_eq!(&fb.rgba[16..20], &[255, 0, 0, 255]); // pixel 4 red
        assert_eq!(&fb.rgba[20..24], &[0, 255, 0, 255]); // pixel 5 green
        assert_eq!(&fb.rgba[28..32], &[0, 255, 0, 255]);

        // Palette RLE: 1 palette entry (red), run length 8 (0x80 | 0 then 7)
        let plain = [129u8, 0, 0, 255, 0x80, 7];
        let mut dec = VncDecoders::default();
        let comp = zlib_compress(&plain);
        let mut stream = (comp.len() as u32).to_be_bytes().to_vec();
        stream.extend_from_slice(&comp);
        read_zrle(&mut &stream[..], &mut fb, 0, 0, 4, 2, &mut dec).unwrap();
        for px in fb.rgba.chunks_exact(4) {
            assert_eq!(px, [255, 0, 0, 255]);
        }
    }

    #[test]
    fn tight_copy_palette_gradient_fill_and_compact_len() {
        // Raw copy (dataSize 6 < 12): no length prefix, RGB triples.
        let mut fb = FrameBuffer::new(2, 1);
        let mut dec = VncDecoders::default();
        let wire = [0x00u8, 255, 0, 0, 0, 255, 0];
        read_tight(&mut &wire[..], &mut fb, 0, 0, 2, 1, &mut dec).unwrap();
        assert_eq!(&fb.rgba[0..4], &[255, 0, 0, 255]);
        assert_eq!(&fb.rgba[4..8], &[0, 255, 0, 255]);

        // Compressed copy with explicit filter (sub=4, id 0) on zlib stream 0,
        // with the stream-0 reset bit set (control = 0x41).
        let rgb: Vec<u8> = vec![255, 0, 0, 0, 255, 0, 0, 0, 255, 10, 20, 30];
        let comp = zlib_compress(&rgb);
        assert!(comp.len() < 128);
        let mut wire = vec![0x41u8, 0x00, comp.len() as u8];
        wire.extend_from_slice(&comp);
        let mut fb = FrameBuffer::new(4, 1);
        read_tight(&mut &wire[..], &mut fb, 0, 0, 4, 1, &mut dec).unwrap();
        assert_eq!(&fb.rgba[0..4], &[255, 0, 0, 255]);
        assert_eq!(&fb.rgba[4..8], &[0, 255, 0, 255]);
        assert_eq!(&fb.rgba[8..12], &[0, 0, 255, 255]);
        assert_eq!(&fb.rgba[12..16], &[10, 20, 30, 255]);

        // Palette filter, 2 colours (1 bit per pixel, MSB first), raw payload.
        let mut wire = vec![0x40u8, 0x01, 0x01];
        wire.extend_from_slice(&[255, 0, 0, 0, 255, 0]);
        wire.push(0b1010_0000);
        let mut fb = FrameBuffer::new(4, 1);
        let mut dec2 = VncDecoders::default();
        read_tight(&mut &wire[..], &mut fb, 0, 0, 4, 1, &mut dec2).unwrap();
        assert_eq!(&fb.rgba[0..4], &[0, 255, 0, 255]);
        assert_eq!(&fb.rgba[4..8], &[255, 0, 0, 255]);
        assert_eq!(&fb.rgba[8..12], &[0, 255, 0, 255]);
        assert_eq!(&fb.rgba[12..16], &[255, 0, 0, 255]);

        // Palette filter, 4 colours (1 byte per index), compressed on stream 2.
        let mut pal = vec![(0x04u8 | 0x02) << 4, 0x01, 0x03];
        pal.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]); // 4 entries
        let idx: Vec<u8> = (0..16u8).map(|i| i % 4).collect();
        let comp = zlib_compress(&idx);
        let mut wire = pal;
        wire.push(comp.len() as u8);
        wire.extend_from_slice(&comp);
        let mut fb = FrameBuffer::new(4, 4);
        let mut dec3 = VncDecoders::default();
        read_tight(&mut &wire[..], &mut fb, 0, 0, 4, 4, &mut dec3).unwrap();
        for (i, px) in fb.rgba.chunks_exact(4).enumerate() {
            let e = (i % 4) * 3;
            assert_eq!(px, [e as u8 + 1, e as u8 + 2, e as u8 + 3, 255]);
        }

        // Gradient filter (24-bit), 2x1 raw payload: second pixel is a delta on
        // top of the previous pixel (zero predictor).
        let wire = [0x40u8, 0x02, 200, 100, 50, 10, 10, 10];
        let mut fb = FrameBuffer::new(2, 1);
        let mut dec4 = VncDecoders::default();
        read_tight(&mut &wire[..], &mut fb, 0, 0, 2, 1, &mut dec4).unwrap();
        assert_eq!(&fb.rgba[0..4], &[200, 100, 50, 255]);
        assert_eq!(&fb.rgba[4..8], &[210, 110, 60, 255]);

        // Fill subencoding.
        let wire = [0x80u8, 1, 2, 3];
        let mut fb = FrameBuffer::new(2, 2);
        read_tight(&mut &wire[..], &mut fb, 0, 0, 2, 2, &mut dec4).unwrap();
        for px in fb.rgba.chunks_exact(4) {
            assert_eq!(px, [1, 2, 3, 255]);
        }

        // Compact length: 2-byte little-endian 7-bit groups for >= 128 bytes.
        let (w, h) = (20usize, 20usize);
        let mut big_plain = vec![0u8; w * h * 3];
        let mut state = 0x1234_5678u32;
        for b in big_plain.iter_mut() {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            *b = (state >> 24) as u8;
        }
        let comp = zlib_compress(&big_plain);
        let n = comp.len();
        assert!(n >= 128 && n < 16384);
        let mut wire = vec![0x00u8, 0x80 | (n & 0x7f) as u8, (n >> 7) as u8];
        wire.extend_from_slice(&comp);
        let mut fb_big = FrameBuffer::new(w as u16, h as u16);
        let mut dec5 = VncDecoders::default();
        read_tight(&mut &wire[..], &mut fb_big, 0, 0, w as u16, h as u16, &mut dec5).unwrap();
        assert_eq!(&fb_big.rgba[0..4], &[big_plain[0], big_plain[1], big_plain[2], 255]);
        assert_eq!(&fb_big.rgba[4..8], &[big_plain[3], big_plain[4], big_plain[5], 255]);

        // Unknown filter id must be reported.
        let bad = [0x40u8, 0x07, 0x00];
        assert!(read_tight(&mut &bad[..], &mut fb, 0, 0, 2, 1, &mut dec).is_err());
    }

    #[test]
    fn tight_jpeg_filter() {
        let (w, h) = (24usize, 16usize);
        let mut rgb = Vec::with_capacity(w * h * 3);
        for y in 0..h {
            for x in 0..w {
                rgb.extend_from_slice(&[200, (x * 8) as u8, (y * 12) as u8]);
            }
        }
        let mut jpg = Vec::new();
        let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpg, 98);
        enc.encode(&rgb, w as u32, h as u32, image::ExtendedColorType::Rgb8).unwrap();

        // Control byte 0x90 = subencoding 9 (JPEG), no stream resets.
        let mut wire = vec![0x90u8];
        let n = jpg.len();
        if n < 128 {
            wire.push(n as u8);
        } else {
            assert!(n < 16384);
            wire.push(0x80 | (n & 0x7f) as u8);
            wire.push((n >> 7) as u8);
        }
        wire.extend_from_slice(&jpg);
        let mut fb = FrameBuffer::new(w as u16, h as u16);
        let mut dec = VncDecoders::default();
        read_tight(&mut &wire[..], &mut fb, 0, 0, w as u16, h as u16, &mut dec).unwrap();
        let px = &fb.rgba[0..4];
        assert!(px[0] > 180 && px[0] < 220, "red channel {}", px[0]);
        assert!(px[1] < 40, "green channel {}", px[1]);
        assert!(px[2] < 40, "blue channel {}", px[2]);
        assert_eq!(px[3], 255);
        // Bottom-right pixel picks up the blue gradient.
        let last = &fb.rgba[fb.rgba.len() - 4..];
        assert!(last[2] > 120, "bottom-right blue channel {}", last[2]);
    }

    #[test]
    fn spawn_streams_framebuffer_and_sends_input() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
            s.write_all(b"RFB 003.008\n").unwrap();
            let mut ver = [0u8; 12];
            s.read_exact(&mut ver).unwrap();
            s.write_all(&[1, SEC_NONE]).unwrap();
            read_u8(&mut s).unwrap();
            s.write_all(&0u32.to_be_bytes()).unwrap();
            read_u8(&mut s).unwrap(); // ClientInit
            s.write_all(&2u16.to_be_bytes()).unwrap();
            s.write_all(&1u16.to_be_bytes()).unwrap();
            s.write_all(&[0u8; 16]).unwrap();
            s.write_all(&4u32.to_be_bytes()).unwrap();
            s.write_all(b"mock").unwrap();
            // SetPixelFormat (20), SetEncodings (4 + N*4), FBUpdateRequest (10)
            read_client_bytes(&mut s, 20);
            let mut hdr = [0u8; 4];
            s.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr[0], 2);
            let count = u16::from_be_bytes([hdr[2], hdr[3]]);
            read_client_bytes(&mut s, count as usize * 4);
            read_client_bytes(&mut s, 10);
            // Send a Raw update: 2x1 red, blue.
            let mut msg = vec![0u8, 0u8];
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&[0, 0, 0, 0, 0, 2, 0, 1]);
            msg.extend_from_slice(&ENC_RAW.to_be_bytes());
            msg.extend_from_slice(&[0, 0, 255, 0, 255, 0, 0, 0]);
            s.write_all(&msg).unwrap();
            s.flush().unwrap();
            let mut saw_pointer = false;
            let mut key_events = 0;
            let deadline = std::time::Instant::now() + Duration::from_secs(4);
            while std::time::Instant::now() < deadline && !(saw_pointer && key_events >= 2) {
                let mut t = [0u8; 1];
                if s.read_exact(&mut t).is_err() {
                    break;
                }
                match t[0] {
                    3 => {
                        let mut rest = [0u8; 9];
                        if s.read_exact(&mut rest).is_err() {
                            break;
                        }
                    }
                    5 => {
                        let mut rest = [0u8; 5];
                        s.read_exact(&mut rest).unwrap();
                        assert_eq!(rest, [1, 0, 10, 0, 20]);
                        saw_pointer = true;
                    }
                    4 => {
                        let mut rest = [0u8; 7];
                        s.read_exact(&mut rest).unwrap();
                        assert_eq!(rest[1..], [0, 0, 0, 0, 0, 0x61]);
                        key_events += 1;
                    }
                    other => panic!("unexpected client message type {other}"),
                }
            }
            saw_pointer && key_events >= 2
        });

        let mut sess = spawn(&addr.ip().to_string(), addr.port(), None, None, Duration::from_secs(3)).unwrap();
        assert_eq!(sess.info.width, 2);
        let mut got_update = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline && !got_update {
            match sess.events.try_recv() {
                Ok(VncEvent::Update { x, y, w, h, rgba }) => {
                    assert_eq!((x, y, w, h), (0, 0, 2, 1));
                    assert_eq!(&rgba[0..4], &[255, 0, 0, 255]);
                    assert_eq!(&rgba[4..8], &[0, 0, 255, 255]);
                    got_update = true;
                }
                Ok(_) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        assert!(got_update, "no framebuffer update event received");
        sess.input.send(VncInput::Pointer { mask: 1, x: 10, y: 20 }).unwrap();
        sess.input.send(VncInput::Key { down: true, keysym: 0x61 }).unwrap();
        sess.input.send(VncInput::Key { down: false, keysym: 0x61 }).unwrap();
        assert!(server.join().unwrap(), "mock server did not receive pointer/key input");
    }

    #[test]
    fn message_encoders() {
        assert_eq!(set_pixel_format_msg().len(), 20);
        // 4-byte header + 6 encodings
        assert_eq!(set_encodings_msg().len(), 28);
        assert_eq!(fb_update_request(true, 1, 2, 3, 4), [3, 1, 0, 1, 0, 2, 0, 3, 0, 4]);
        assert_eq!(key_event(true, 0x61), [4, 1, 0, 0, 0, 0, 0, 0x61]);
        assert_eq!(pointer_event(1, 10, 20), [5, 1, 0, 10, 0, 20]);
    }
}
