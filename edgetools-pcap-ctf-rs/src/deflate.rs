//! Pure-Rust RFC 1951 DEFLATE, RFC 1950 ZLIB, and RFC 1952 GZIP decompressor with hard output cap.

const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

const LEN_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn ensure(&mut self, n: u8) {
        while self.bit_count < n && self.pos < self.data.len() {
            self.bit_buf |= (self.data[self.pos] as u64) << self.bit_count;
            self.pos += 1;
            self.bit_count += 8;
        }
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, String> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(n);
        if self.bit_count < n {
            return Err("unexpected EOF in DEFLATE bitstream".to_string());
        }
        let mask = (1u64 << n) - 1;
        let val = (self.bit_buf & mask) as u32;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop = self.bit_count & 7;
        self.bit_buf >>= drop;
        self.bit_count -= drop;
    }

    fn read_bytes_aligned(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.read_bits(8)? as u8);
        }
        Ok(out)
    }

    fn bytes_consumed(&self) -> usize {
        self.pos - ((self.bit_count / 8) as usize)
    }
}

struct HuffmanTable {
    max_bits: u8,
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn build(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u16; 16];
        let mut max_bits = 0u8;
        for &len in lengths {
            if len > 15 {
                return Err("Huffman code length > 15".to_string());
            }
            if len > 0 {
                counts[len as usize] += 1;
                if len > max_bits {
                    max_bits = len;
                }
            }
        }
        if max_bits == 0 {
            return Ok(Self {
                max_bits: 0,
                counts,
                symbols: Vec::new(),
            });
        }
        let mut left: i32 = 1;
        for bits in 1..=15 {
            left <<= 1;
            left -= counts[bits] as i32;
            if left < 0 {
                return Err("oversubscribed Huffman tree".to_string());
            }
        }
        let mut offsets = [0usize; 16];
        for bits in 1..15 {
            offsets[bits + 1] = offsets[bits] + counts[bits] as usize;
        }
        let total: usize = counts.iter().map(|&c| c as usize).sum();
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let idx = offsets[len as usize];
                symbols[idx] = sym as u16;
                offsets[len as usize] += 1;
            }
        }
        Ok(Self {
            max_bits,
            counts,
            symbols,
        })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, String> {
        if self.max_bits == 0 {
            return Err("decode from empty Huffman tree".to_string());
        }
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;
        for len in 1..=self.max_bits {
            code |= br.read_bits(1)? as i32;
            let count = self.counts[len as usize] as i32;
            if code - count < first {
                return Ok(self.symbols[index + (code - first) as usize]);
            }
            index += count as usize;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err("invalid Huffman code in DEFLATE stream".to_string())
    }
}

fn fixed_lit_table() -> HuffmanTable {
    let mut lengths = [0u8; 288];
    for l in &mut lengths[0..144] {
        *l = 8;
    }
    for l in &mut lengths[144..256] {
        *l = 9;
    }
    for l in &mut lengths[256..280] {
        *l = 7;
    }
    for l in &mut lengths[280..288] {
        *l = 8;
    }
    HuffmanTable::build(&lengths).expect("static fixed litlen tree")
}

fn fixed_dist_table() -> HuffmanTable {
    let lengths = [5u8; 32];
    HuffmanTable::build(&lengths).expect("static fixed dist tree")
}

pub fn inflate_raw_with_consumed(
    input: &[u8],
    max_output_bytes: usize,
) -> Result<(Vec<u8>, usize), String> {
    let mut br = BitReader::new(input);
    let mut out = Vec::new();
    let fixed_lit = fixed_lit_table();
    let fixed_dist = fixed_dist_table();

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                let header = br.read_bytes_aligned(4)?;
                let len = u16::from_le_bytes([header[0], header[1]]) as usize;
                let nlen = u16::from_le_bytes([header[2], header[3]]);
                if (len as u16) != !nlen {
                    return Err("invalid stored block length check".to_string());
                }
                if out.len().saturating_add(len) > max_output_bytes {
                    return Err("decompressed output exceeds safety limit".to_string());
                }
                let block = br.read_bytes_aligned(len)?;
                out.extend_from_slice(&block);
            }
            1 => {
                decode_block(&mut br, &fixed_lit, &fixed_dist, &mut out, max_output_bytes)?;
            }
            2 => {
                let hlit = br.read_bits(5)? as usize + 257;
                let hdist = br.read_bits(5)? as usize + 1;
                let hclen = br.read_bits(4)? as usize + 4;
                if hlit > 286 || hdist > 30 {
                    return Err("invalid dynamic Huffman table sizes".to_string());
                }
                let mut cl_lengths = [0u8; 19];
                for i in 0..hclen {
                    cl_lengths[CL_ORDER[i]] = br.read_bits(3)? as u8;
                }
                let cl_table = HuffmanTable::build(&cl_lengths)?;
                let total = hlit + hdist;
                let mut lengths = Vec::with_capacity(total);
                while lengths.len() < total {
                    let sym = cl_table.decode(&mut br)? as usize;
                    match sym {
                        0..=15 => lengths.push(sym as u8),
                        16 => {
                            let prev = *lengths
                                .last()
                                .ok_or_else(|| "repeat code with no previous length".to_string())?;
                            let repeat = br.read_bits(2)? as usize + 3;
                            if lengths.len() + repeat > total {
                                return Err("Huffman length repeat overflow".to_string());
                            }
                            for _ in 0..repeat {
                                lengths.push(prev);
                            }
                        }
                        17 => {
                            let repeat = br.read_bits(3)? as usize + 3;
                            if lengths.len() + repeat > total {
                                return Err("Huffman zero-repeat overflow".to_string());
                            }
                            lengths.resize(lengths.len() + repeat, 0);
                        }
                        18 => {
                            let repeat = br.read_bits(7)? as usize + 11;
                            if lengths.len() + repeat > total {
                                return Err("Huffman long-zero-repeat overflow".to_string());
                            }
                            lengths.resize(lengths.len() + repeat, 0);
                        }
                        _ => return Err("invalid code length symbol".to_string()),
                    }
                }
                let lit_table = HuffmanTable::build(&lengths[..hlit])?;
                let dist_table = HuffmanTable::build(&lengths[hlit..])?;
                decode_block(&mut br, &lit_table, &dist_table, &mut out, max_output_bytes)?;
            }
            _ => return Err("invalid DEFLATE block type 3".to_string()),
        }
        if bfinal != 0 {
            break;
        }
    }

    Ok((out, br.bytes_consumed()))
}

fn decode_block(
    br: &mut BitReader<'_>,
    lit_table: &HuffmanTable,
    dist_table: &HuffmanTable,
    out: &mut Vec<u8>,
    max_output_bytes: usize,
) -> Result<(), String> {
    loop {
        let sym = lit_table.decode(br)? as usize;
        if sym < 256 {
            if out.len() >= max_output_bytes {
                return Err("decompressed output exceeds safety limit".to_string());
            }
            out.push(sym as u8);
        } else if sym == 256 {
            break;
        } else if sym <= 285 {
            let lidx = sym - 257;
            let extra = LEN_EXTRA[lidx];
            let length = LEN_BASE[lidx] + br.read_bits(extra)? as usize;
            let dsym = dist_table.decode(br)? as usize;
            if dsym >= 30 {
                return Err("invalid distance symbol".to_string());
            }
            let dist = DIST_BASE[dsym] + br.read_bits(DIST_EXTRA[dsym])? as usize;
            if dist == 0 || dist > out.len() {
                return Err("DEFLATE back-reference out of range".to_string());
            }
            if out.len().saturating_add(length) > max_output_bytes {
                return Err("decompressed output exceeds safety limit".to_string());
            }
            for _ in 0..length {
                let b = out[out.len() - dist];
                out.push(b);
            }
        } else {
            return Err("invalid literal/length symbol".to_string());
        }
    }
    Ok(())
}

pub fn inflate_raw(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, String> {
    inflate_raw_with_consumed(input, max_output_bytes).map(|(v, _)| v)
}

pub fn inflate_gzip_with_consumed(
    input: &[u8],
    max_output_bytes: usize,
) -> Result<(Vec<u8>, usize), String> {
    if input.len() < 18 || input[0] != 0x1f || input[1] != 0x8b || input[2] != 0x08 {
        return Err("invalid gzip header".to_string());
    }
    let flg = input[3];
    if flg & 0xE0 != 0 {
        return Err("invalid gzip reserved flags".to_string());
    }
    let mut pos = 10usize;
    if flg & 0x04 != 0 {
        if pos + 2 > input.len() {
            return Err("truncated gzip FEXTRA".to_string());
        }
        let xlen = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
        pos += 2;
        if pos + xlen > input.len() {
            return Err("truncated gzip FEXTRA payload".to_string());
        }
        pos += xlen;
    }
    if flg & 0x08 != 0 {
        while pos < input.len() && input[pos] != 0 {
            pos += 1;
        }
        if pos >= input.len() {
            return Err("unterminated gzip FNAME".to_string());
        }
        pos += 1;
    }
    if flg & 0x10 != 0 {
        while pos < input.len() && input[pos] != 0 {
            pos += 1;
        }
        if pos >= input.len() {
            return Err("unterminated gzip FCOMMENT".to_string());
        }
        pos += 1;
    }
    if flg & 0x02 != 0 {
        if pos + 2 > input.len() {
            return Err("truncated gzip FHCRC".to_string());
        }
        pos += 2;
    }
    let (data, consumed) = inflate_raw_with_consumed(&input[pos..], max_output_bytes)?;
    let end = (pos + consumed + 8).min(input.len());
    Ok((data, end))
}

pub fn inflate_gzip(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, String> {
    inflate_gzip_with_consumed(input, max_output_bytes).map(|(v, _)| v)
}

pub fn inflate_zlib(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, String> {
    if input.len() < 6 {
        return Err("truncated zlib header".to_string());
    }
    let cmf = input[0];
    let flg = input[1];
    if (cmf & 0x0f) != 8 || (((cmf as u16) << 8) | (flg as u16)) % 31 != 0 {
        return Err("invalid zlib header".to_string());
    }
    let mut start = 2usize;
    if flg & 0x20 != 0 {
        if input.len() < 10 {
            return Err("truncated zlib preset dict".to_string());
        }
        start += 4;
    }
    inflate_raw(&input[start..], max_output_bytes)
}

pub fn deflate_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + (data.len() / 65535 + 1) * 5);
    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
        return out;
    }
    let chunks: Vec<&[u8]> = data.chunks(65535).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        let is_last = i + 1 == chunks.len();
        out.push(if is_last { 0x01 } else { 0x00 });
        let len = chunk.len() as u16;
        let nlen = !len;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320u32 & mask);
        }
    }
    !crc
}

pub fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 24);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);
    out.extend_from_slice(&deflate_stored(data));
    out.extend_from_slice(&crc32_ieee(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}
