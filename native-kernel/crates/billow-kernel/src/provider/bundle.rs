//! Select rule-provider entries from the local 7z bundle. Keep only the requested
//! names and stream over solid blocks without retaining other entries' contents.
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use lzma_rust2::{Lzma2Reader, LzmaReader};
use zesven::format::header::StartHeader;
use zesven::format::reader::{read_bool_vector, read_u8, read_variable_u64};
use zesven::format::streams::{Folder, PackInfo, ResourceLimits, SubStreamsInfo, UnpackInfo};
use zesven::format::{property_id, SIGNATURE_HEADER_SIZE};

const BUNDLE_NAME: &str = "BundleMRS.7z";
const MAX_HEADER: u64 = 8 << 20;
const MAX_MEMBER: u64 = 16 << 20;
const MAX_BLOCK: u64 = 128 << 20;
const DECODER_LIMIT_KIB: u32 = if cfg!(target_os = "ios") {
    8 << 10
} else {
    32 << 10
};

pub(super) struct Bundle {
    file: File,
    members: HashMap<String, Member>,
    active: Mutex<Option<ActiveBlock>>,
}

struct ActiveBlock {
    block: Arc<Block>,
    stream: Box<dyn Read + Send>,
    offset: u64,
}

struct Member {
    block: Option<Arc<Block>>,
    offset: u64,
    size: u64,
    crc: Option<u32>,
}

struct Block {
    folder: Folder,
    start: u64,
    packed_size: u64,
}

impl Bundle {
    pub(super) fn open(base_dir: &Path, requested: &BTreeSet<&str>) -> io::Result<Self> {
        let mut options = File::options();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        let file = options.open(bundle_path(base_dir))?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(invalid("bundle is not a regular file"));
        }
        let mut file = BufReader::new(file);
        let members = read_index(&mut file, metadata.len(), requested)?;
        Ok(Self {
            file: file.into_inner(),
            members,
            active: Mutex::new(None),
        })
    }

    pub(super) fn read(&self, name: &str) -> io::Result<Vec<u8>> {
        let entry = self
            .members
            .get(name)
            .ok_or_else(|| invalid("entry not found"))?;
        let mut bytes = Vec::new();
        if let Some(block) = &entry.block {
            let mut active = self
                .active
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let mut cursor = match active.take() {
                Some(cursor)
                    if Arc::ptr_eq(block, &cursor.block) && cursor.offset <= entry.offset =>
                {
                    cursor
                }
                previous => {
                    // File clones share a seek position. Keep at most one live reader.
                    drop(previous);
                    ActiveBlock {
                        block: block.clone(),
                        stream: block.decoder(BufReader::new(self.file.try_clone()?))?,
                        offset: 0,
                    }
                }
            };
            let distance = entry.offset - cursor.offset;
            let skipped = io::copy(&mut cursor.stream.by_ref().take(distance), &mut io::sink())?;
            if skipped != distance {
                return Err(invalid("bundle block ended before the requested entry"));
            }
            bytes = read_bytes(&mut cursor.stream, entry.size, MAX_MEMBER)?;
            verify_crc(&bytes, entry.crc)?;
            // The current entry and cursor account for two references. Only
            // a block with another selected entry can reuse the decoder.
            if Arc::strong_count(block) > 2 {
                cursor.offset = entry.offset + entry.size;
                *active = Some(cursor);
            }
        }
        Ok(bytes)
    }
}

fn bundle_path(base_dir: &Path) -> PathBuf {
    let default = base_dir.join(BUNDLE_NAME);
    if default.is_file() {
        return default;
    }
    fs::read_dir(base_dir)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .find(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(BUNDLE_NAME))
                && entry.path().is_file()
        })
        .map_or(default, |entry| entry.path())
}

fn read_index(
    file: &mut BufReader<File>,
    file_len: u64,
    requested: &BTreeSet<&str>,
) -> io::Result<HashMap<String, Member>> {
    let start = StartHeader::parse(file).map_err(invalid)?;
    let pos = start.next_header_position();
    check_range(pos, start.next_header_size, file_len)?;
    file.seek(SeekFrom::Start(pos))?;
    let mut raw = read_bytes(file, start.next_header_size, MAX_HEADER)?;
    verify_crc(&raw, Some(start.next_header_crc))?;
    let limits = ResourceLimits::new()
        .max_entries(150_000)
        .max_header_bytes(MAX_HEADER)
        .max_total_unpacked(MAX_BLOCK)
        .max_entry_unpacked(MAX_MEMBER);
    if let Some((&property_id::ENCODED_HEADER, mut stream_data)) = raw.split_first() {
        let (pack, unpack, _) = read_streams(&mut stream_data, &limits)?;
        let [folder] = unpack.folders.as_slice() else {
            return Err(invalid("encoded header must have one folder"));
        };
        let [packed_size] = pack.pack_sizes.as_slice() else {
            return Err(invalid("encoded header must have one packed stream"));
        };
        let block = Block {
            folder: folder.clone(),
            start: pack
                .pack_pos
                .checked_add(SIGNATURE_HEADER_SIZE)
                .ok_or_else(|| invalid("invalid packed header offset"))?,
            packed_size: *packed_size,
        };
        check_range(block.start, block.packed_size, pos)?;
        let size = block.size()?;
        if size > MAX_HEADER {
            return Err(invalid("encoded header exceeds the unpacked size limit"));
        }
        raw = read_bytes(&mut block.decoder(file)?, size, MAX_HEADER)?;
        verify_crc(&raw, block.folder.unpack_crc)?;
    }
    let mut header = raw.as_slice();
    if read_u8(&mut header)? != property_id::HEADER {
        return Err(invalid("invalid bundle header"));
    }
    let mut streams = None;
    let mut files = Files::default();
    loop {
        match read_u8(&mut header)? {
            property_id::MAIN_STREAMS_INFO => streams = Some(read_streams(&mut header, &limits)?),
            property_id::ADDITIONAL_STREAMS_INFO => {
                read_streams(&mut header, &limits)?;
            }
            property_id::FILES_INFO => files = Files::parse(&mut header, &limits, requested)?,
            property_id::ARCHIVE_PROPERTIES => {
                while read_u8(&mut header)? != property_id::END {
                    property_bytes(&mut header)?;
                }
            }
            property_id::END => break,
            _ => return Err(invalid("unsupported bundle header property")),
        }
    }
    map_members(streams.unwrap_or_default(), files, file_len)
}

type Streams = (PackInfo, UnpackInfo, Option<SubStreamsInfo>);

fn read_streams(header: &mut &[u8], limits: &ResourceLimits) -> io::Result<Streams> {
    let mut pack = PackInfo::default();
    let mut unpack = UnpackInfo::default();
    let mut substreams = None;
    loop {
        match read_u8(header)? {
            property_id::PACK_INFO => pack = PackInfo::parse(header, limits).map_err(invalid)?,
            property_id::UNPACK_INFO => {
                unpack = UnpackInfo::parse(header, limits).map_err(invalid)?
            }
            property_id::SUBSTREAMS_INFO => {
                substreams =
                    Some(SubStreamsInfo::parse(header, &unpack.folders, limits).map_err(invalid)?)
            }
            property_id::END => return Ok((pack, unpack, substreams)),
            _ => return Err(invalid("unsupported bundle stream property")),
        }
    }
}

#[derive(Default)]
struct Files {
    count: usize,
    selected: HashMap<usize, String>,
    empty_streams: Vec<bool>,
    empty_files: Vec<bool>,
    anti_items: Vec<bool>,
}

impl Files {
    fn parse(
        header: &mut &[u8],
        limits: &ResourceLimits,
        requested: &BTreeSet<&str>,
    ) -> io::Result<Self> {
        let count = read_variable_u64(header)?;
        if count > limits.max_entries as u64 {
            return Err(invalid("bundle contains too many files"));
        }
        let mut files = Self {
            count: count as usize,
            ..Self::default()
        };
        let names: HashMap<Vec<u8>, &str> = requested
            .iter()
            .map(|name| {
                let encoded = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
                (encoded, *name)
            })
            .collect();
        loop {
            let property = read_u8(header)?;
            if property == property_id::END {
                return Ok(files);
            }
            let mut value = property_bytes(header)?;
            match property {
                property_id::NAME => {
                    if read_u8(&mut value)? != 0 {
                        return Err(invalid("bundle uses external file names"));
                    }
                    let mut index = 0;
                    let mut start = 0;
                    for (position, code) in value.chunks_exact(2).enumerate() {
                        if code == [0, 0] {
                            let end = position * 2;
                            if let Some(name) = names.get(&value[start..end]) {
                                files.selected.insert(index, (*name).to_owned());
                            }
                            index += 1;
                            start = end + 2;
                        }
                    }
                    if index != files.count || start != value.len() {
                        return Err(invalid("bundle file name count does not match its entries"));
                    }
                }
                property_id::EMPTY_STREAM => {
                    files.empty_streams = read_bool_vector(&mut value, files.count)?
                }
                property_id::EMPTY_FILE | property_id::ANTI => {
                    let count = files.empty_streams.iter().filter(|empty| **empty).count();
                    let bits = read_bool_vector(&mut value, count)?;
                    if property == property_id::EMPTY_FILE {
                        files.empty_files = bits;
                    } else {
                        files.anti_items = bits;
                    }
                }
                _ => {}
            }
        }
    }

    fn streamed(&self, members: &mut HashMap<String, Member>) -> impl Iterator<Item = usize> + '_ {
        let mut empty_idx = 0;
        // Handle empty files separately so they do not consume a substream.
        for (index, empty) in self.empty_streams.iter().enumerate() {
            if *empty {
                if self.empty_files.get(empty_idx) == Some(&true)
                    && self.anti_items.get(empty_idx) != Some(&true)
                {
                    if let Some(name) = self.selected.get(&index) {
                        members.insert(
                            name.clone(),
                            Member {
                                block: None,
                                offset: 0,
                                size: 0,
                                crc: None,
                            },
                        );
                    }
                }
                empty_idx += 1;
            }
        }
        (0..self.count).filter(|index| self.empty_streams.get(*index) != Some(&true))
    }
}

fn property_bytes<'a>(header: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let size = usize::try_from(read_variable_u64(header)?).map_err(invalid)?;
    let (payload, rest) = header
        .split_at_checked(size)
        .ok_or_else(|| invalid("bundle property extends past its header"))?;
    *header = rest;
    Ok(payload)
}

fn map_members(
    (pack, unpack, substreams): Streams,
    files: Files,
    file_len: u64,
) -> io::Result<HashMap<String, Member>> {
    let mut members = HashMap::new();
    let mut entries = files.streamed(&mut members);
    let mut start = pack
        .pack_pos
        .checked_add(SIGNATURE_HEADER_SIZE)
        .ok_or_else(|| invalid("invalid data pack offset"))?;
    let mut sizes = pack.pack_sizes.into_iter();
    let mut unpack_sizes = substreams
        .iter()
        .flat_map(|info| info.unpack_sizes.iter().copied());
    let mut digests = substreams
        .iter()
        .flat_map(|info| info.digests.iter().copied());
    for (index, folder) in unpack.folders.into_iter().enumerate() {
        let mut packed_size = 0u64;
        for _ in &folder.packed_streams {
            packed_size = packed_size
                .checked_add(
                    sizes
                        .next()
                        .ok_or_else(|| invalid("missing data pack size"))?,
                )
                .ok_or_else(|| invalid("invalid data pack size"))?;
        }
        check_range(start, packed_size, file_len)?;
        let count = substreams
            .as_ref()
            .and_then(|info| info.num_unpack_streams_in_folders.get(index))
            .copied()
            .unwrap_or(1);
        let size = folder
            .final_unpack_size()
            .ok_or_else(|| invalid("missing data block size"))?;
        let mut offset = 0u64;
        let mut block = None;
        for _ in 0..count {
            let entry = entries
                .next()
                .ok_or_else(|| invalid("missing data entry"))?;
            let entry_size = if substreams.is_some() {
                unpack_sizes
                    .next()
                    .ok_or_else(|| invalid("missing data entry size"))?
            } else {
                size
            };
            let crc =
                digests
                    .next()
                    .flatten()
                    .or(if count == 1 { folder.unpack_crc } else { None });
            let end = offset
                .checked_add(entry_size)
                .filter(|end| *end <= size)
                .ok_or_else(|| invalid("invalid data entry size"))?;
            if let Some(name) = files.selected.get(&entry) {
                let block = block.get_or_insert_with(|| {
                    Arc::new(Block {
                        folder: folder.clone(),
                        start,
                        packed_size,
                    })
                });
                members.insert(
                    name.clone(),
                    Member {
                        block: Some(block.clone()),
                        offset,
                        size: entry_size,
                        crc,
                    },
                );
            }
            offset = end;
        }
        if offset != size {
            return Err(invalid("unpacked block size does not match its entries"));
        }
        start += packed_size;
    }
    if sizes.next().is_some() || entries.next().is_some() || unpack_sizes.next().is_some() {
        return Err(invalid("incomplete bundle stream map"));
    }
    Ok(members)
}

impl Block {
    fn size(&self) -> io::Result<u64> {
        self.folder
            .final_unpack_size()
            .filter(|size| *size <= MAX_BLOCK)
            .ok_or_else(|| invalid("bundle block exceeds the unpacked size limit"))
    }

    fn decoder<'a>(
        &self,
        mut file: impl Read + Seek + Send + 'a,
    ) -> io::Result<Box<dyn Read + Send + 'a>> {
        let [coder] = self.folder.coders.as_slice() else {
            return Err(invalid("bundle block uses a chain of codecs"));
        };
        if coder.num_in_streams != 1 || coder.num_out_streams != 1 {
            return Err(invalid("bundle block uses multiple inputs or outputs"));
        }
        let size = self.size()?;
        file.seek(SeekFrom::Start(self.start))?;
        let source = file.take(self.packed_size);
        let properties = coder.properties.as_deref().unwrap_or_default();
        // This stream cannot refer further back than the data it produces.
        let dictionary_bound = size.max(4096) as u32;
        match (coder.method_id.as_slice(), properties) {
            ([0], []) => Ok(Box::new(source)),
            ([3, 1, 1], [props, a, b, c, d]) => {
                let dict = u32::from_le_bytes([*a, *b, *c, *d]).min(dictionary_bound);
                if lzma_rust2::lzma_get_memory_usage_by_props(dict, *props)? > DECODER_LIMIT_KIB {
                    return Err(invalid("bundle LZMA dictionary exceeds the memory limit"));
                }
                Ok(Box::new(LzmaReader::new_with_props(
                    source, size, *props, dict, None,
                )?))
            }
            ([0x21], [props]) if *props <= 40 => {
                let dict = if *props == 40 {
                    u32::MAX
                } else {
                    (2 | u32::from(*props & 1)) << (props / 2 + 11)
                };
                Ok(Box::new(Lzma2Reader::new_mem_limit(
                    source,
                    dict.min(dictionary_bound),
                    DECODER_LIMIT_KIB,
                    None,
                )?))
            }
            ([4, 1, 8], []) => Ok(Box::new(flate2::read::DeflateDecoder::new(source))),
            _ => Err(invalid("unsupported bundle codec or codec properties")),
        }
    }
}

fn check_range(start: u64, size: u64, end: u64) -> io::Result<()> {
    if start.checked_add(size).is_none_or(|pos| pos > end) {
        return Err(invalid("bundle stream lies outside the archive"));
    }
    Ok(())
}

fn read_bytes(reader: &mut impl Read, size: u64, limit: u64) -> io::Result<Vec<u8>> {
    if size > limit {
        return Err(invalid(format!(
            "bundle entry is {size} bytes, above limit {limit}"
        )));
    }
    let mut bytes = vec![0; size as usize];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn verify_crc(bytes: &[u8], expected: Option<u32>) -> io::Result<()> {
    if expected.is_some_and(|crc| crc32fast::hash(bytes) != crc) {
        return Err(invalid("bundle data checksum mismatch"));
    }
    Ok(())
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
