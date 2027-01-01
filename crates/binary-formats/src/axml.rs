//! Minimal Android binary XML (`AndroidManifest.xml`) parser.
//!
//! Extracts the manifest facts useful for binary inspection without pulling in
//! the Android SDK: package identity, version, SDK levels, permissions and
//! component class names. Unknown chunks and malformed values are skipped and
//! bounded so truncated manifests return an error instead of panicking.

use super::{read_u16, read_u32};

const CHUNK_STRING_POOL: u16 = 0x0001;
const CHUNK_RESOURCE_MAP: u16 = 0x0180;
const CHUNK_START_ELEMENT: u16 = 0x0102;
const NO_INDEX: u32 = 0xFFFF_FFFF;
const UTF8_FLAG: u32 = 0x0000_0100;

const RES_VERSION_CODE: u32 = 0x0101_021B;
const RES_VERSION_NAME: u32 = 0x0101_021C;
const RES_MIN_SDK: u32 = 0x0101_020C;
const RES_TARGET_SDK: u32 = 0x0101_0270;
const RES_COMPILE_SDK: u32 = 0x0101_0572;
const RES_LABEL: u32 = 0x0101_0001;
const RES_NAME: u32 = 0x0101_0003;

const MAX_STRINGS: usize = 200_000;
const MAX_ATTRIBUTES: usize = 4_096;

/// Facts extracted from a binary `AndroidManifest.xml`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AndroidManifest {
    pub package: Option<String>,
    pub version_code: Option<u64>,
    pub version_name: Option<String>,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub compile_sdk: Option<u32>,
    pub application_name: Option<String>,
    pub application_label: Option<String>,
    pub permissions: Vec<String>,
    pub activities: Vec<String>,
    pub services: Vec<String>,
    pub receivers: Vec<String>,
    pub providers: Vec<String>,
}

#[derive(Clone, Debug)]
enum AttrValue {
    Str(String),
    Int(i64),
    Bool(bool),
    Ref(u32),
    Other(u32),
}

impl AttrValue {
    fn as_str(&self) -> Option<String> {
        match self {
            AttrValue::Str(value) => Some(value.clone()),
            AttrValue::Int(value) => Some(value.to_string()),
            AttrValue::Bool(value) => Some(value.to_string()),
            AttrValue::Ref(value) => Some(format!("@0x{value:08X}")),
            AttrValue::Other(value) => Some(format!("0x{value:08X}")),
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            AttrValue::Int(value) if *value >= 0 => Some(*value as u64),
            AttrValue::Other(value) | AttrValue::Ref(value) => Some(u64::from(*value)),
            AttrValue::Str(value) => value.trim().parse::<u64>().ok(),
            AttrValue::Bool(value) => Some(u64::from(*value)),
            AttrValue::Int(_) => None,
        }
    }
}

#[derive(Clone, Debug)]
struct Attribute {
    name: String,
    resource_id: Option<u32>,
    value: AttrValue,
}

/// Parse binary Android XML. Returns an error for non-AXML input or malformed
/// chunk boundaries; individual unknown chunks are skipped.
pub fn parse(data: &[u8]) -> Result<AndroidManifest, String> {
    if data.len() < 8 {
        return Err("Android XML: truncated header".into());
    }
    let file_type = read_u16(data, 0, true)?;
    let header_size = read_u16(data, 2, true)? as usize;
    let file_size = read_u32(data, 4, true)? as usize;
    if file_type != 0x0003 {
        return Err("Android XML: not a binary XML document".into());
    }
    if header_size < 8 || file_size < header_size || file_size > data.len() {
        return Err("Android XML: invalid document size/header".into());
    }
    let data = &data[..file_size];

    let mut strings: Vec<String> = Vec::new();
    let mut resource_ids: Vec<u32> = Vec::new();
    let mut manifest = AndroidManifest::default();
    let mut pos = header_size;
    while pos + 8 <= data.len() {
        let chunk_type = read_u16(data, pos, true)?;
        let chunk_header = read_u16(data, pos + 2, true)? as usize;
        let chunk_size = read_u32(data, pos + 4, true)? as usize;
        if chunk_size < 8 || chunk_header < 8 || chunk_header > chunk_size {
            return Err(format!("Android XML: invalid chunk at 0x{pos:X}"));
        }
        let end = pos
            .checked_add(chunk_size)
            .ok_or_else(|| "Android XML: chunk size overflow".to_string())?;
        if end > data.len() {
            return Err(format!("Android XML: chunk at 0x{pos:X} extends past end"));
        }
        let chunk = &data[pos..end];
        match chunk_type {
            CHUNK_STRING_POOL => {
                strings = parse_string_pool(chunk, chunk_header)?;
            }
            CHUNK_RESOURCE_MAP => {
                let mut at = chunk_header;
                while at + 4 <= chunk.len() {
                    resource_ids.push(read_u32(chunk, at, true)?);
                    at += 4;
                }
            }
            CHUNK_START_ELEMENT => {
                if let Some((tag, attrs)) =
                    parse_start_element(chunk, chunk_header, &strings, &resource_ids)
                {
                    apply_element(&mut manifest, &tag, &attrs);
                }
            }
            _ => {}
        }
        pos = end;
    }
    Ok(manifest)
}

fn parse_start_element(
    chunk: &[u8],
    header_size: usize,
    strings: &[String],
    resource_ids: &[u32],
) -> Option<(String, Vec<Attribute>)> {
    // ResXMLTree_node (header_size bytes) followed by ResXMLTree_attrExt.
    if header_size < 16 || chunk.len() < header_size + 20 {
        return None;
    }
    let ext = header_size;
    let name_index = read_u32(chunk, ext + 4, true).ok()?;
    let tag = strings.get(name_index as usize)?.clone();
    let attribute_start = read_u16(chunk, ext + 8, true).ok()? as usize;
    let attribute_size = read_u16(chunk, ext + 10, true).ok()? as usize;
    let attribute_count = read_u16(chunk, ext + 12, true).ok()? as usize;
    if attribute_count > MAX_ATTRIBUTES {
        return None;
    }
    let stride = attribute_size.max(20);
    let base = ext.checked_add(attribute_start)?;
    let mut attributes = Vec::with_capacity(attribute_count.min(64));
    for index in 0..attribute_count {
        let at = base.checked_add(index.checked_mul(stride)?)?;
        if at + 20 > chunk.len() {
            break;
        }
        let name_index = read_u32(chunk, at + 4, true).ok()? as usize;
        let Some(name) = strings.get(name_index).cloned() else {
            continue;
        };
        let resource_id = resource_ids.get(name_index).copied();
        let raw_index = read_u32(chunk, at + 8, true).ok()?;
        let data_type = *chunk.get(at + 15)?;
        let data = read_u32(chunk, at + 16, true).ok()?;
        let value = if raw_index != NO_INDEX
            && let Some(raw) = strings.get(raw_index as usize)
        {
            AttrValue::Str(raw.clone())
        } else {
            match data_type {
                0x03 => strings
                    .get(data as usize)
                    .cloned()
                    .map(AttrValue::Str)
                    .unwrap_or(AttrValue::Other(data)),
                0x10 => AttrValue::Int(i64::from(data as i32)),
                0x11 => AttrValue::Int(i64::from(data)),
                0x12 => AttrValue::Bool(data != 0),
                0x01 => AttrValue::Ref(data),
                _ => AttrValue::Other(data),
            }
        };
        attributes.push(Attribute {
            name,
            resource_id,
            value,
        });
    }
    Some((tag, attributes))
}

fn apply_element(manifest: &mut AndroidManifest, tag: &str, attrs: &[Attribute]) {
    let attr = |name: &str, resource_id: u32| -> Option<&Attribute> {
        attrs
            .iter()
            .find(|attr| attr.resource_id == Some(resource_id))
            .or_else(|| attrs.iter().find(|attr| attr.name == name))
    };
    match tag {
        "manifest" => {
            if let Some(value) = attrs
                .iter()
                .find(|attr| attr.name == "package")
                .and_then(|attr| attr.value.as_str())
            {
                manifest.package = Some(value);
            }
            if let Some(attr) = attr("versionCode", RES_VERSION_CODE)
                && let Some(value) = attr.value.as_u64()
            {
                manifest.version_code = Some(value);
            }
            if let Some(value) =
                attr("versionName", RES_VERSION_NAME).and_then(|attr| attr.value.as_str())
            {
                manifest.version_name = Some(value);
            }
            if let Some(value) =
                attr("compileSdkVersion", RES_COMPILE_SDK).and_then(|attr| attr.value.as_u64())
            {
                manifest.compile_sdk = u32::try_from(value).ok();
            }
        }
        "uses-sdk" => {
            if let Some(value) =
                attr("minSdkVersion", RES_MIN_SDK).and_then(|attr| attr.value.as_u64())
            {
                manifest.min_sdk = u32::try_from(value).ok();
            }
            if let Some(value) =
                attr("targetSdkVersion", RES_TARGET_SDK).and_then(|attr| attr.value.as_u64())
            {
                manifest.target_sdk = u32::try_from(value).ok();
            }
        }
        "uses-permission" | "uses-permission-sdk-23" => {
            if let Some(value) = attr("name", RES_NAME).and_then(|attr| attr.value.as_str())
                && !value.is_empty()
                && !manifest.permissions.contains(&value)
            {
                manifest.permissions.push(value);
            }
        }
        "application" => {
            if let Some(value) = attr("name", RES_NAME).and_then(|attr| attr.value.as_str()) {
                manifest.application_name = Some(value);
            }
            if let Some(value) = attr("label", RES_LABEL).and_then(|attr| attr.value.as_str()) {
                manifest.application_label = Some(value);
            }
        }
        "activity" | "activity-alias" => {
            push_component(&mut manifest.activities, attr("name", RES_NAME));
        }
        "service" => push_component(&mut manifest.services, attr("name", RES_NAME)),
        "receiver" => push_component(&mut manifest.receivers, attr("name", RES_NAME)),
        "provider" => push_component(&mut manifest.providers, attr("name", RES_NAME)),
        _ => {}
    }
}

fn push_component(list: &mut Vec<String>, attr: Option<&Attribute>) {
    if let Some(value) = attr.and_then(|attr| attr.value.as_str())
        && !value.is_empty()
        && !list.contains(&value)
    {
        list.push(value);
    }
}

fn parse_string_pool(chunk: &[u8], header_size: usize) -> Result<Vec<String>, String> {
    if chunk.len() < 28 || header_size < 28 {
        return Err("Android XML: truncated string pool".into());
    }
    let count = read_u32(chunk, 8, true)? as usize;
    if count > MAX_STRINGS {
        return Err(format!("Android XML: too many strings ({count})"));
    }
    let flags = read_u32(chunk, 16, true)?;
    let strings_start = read_u32(chunk, 20, true)? as usize;
    let offsets_end = header_size
        .checked_add(
            count
                .checked_mul(4)
                .ok_or_else(|| "Android XML: string offset table overflow".to_string())?,
        )
        .ok_or_else(|| "Android XML: string offset table overflow".to_string())?;
    if offsets_end > chunk.len() || strings_start > chunk.len() {
        return Err("Android XML: string pool tables extend past end".into());
    }
    let utf8 = flags & UTF8_FLAG != 0;
    let mut strings = Vec::with_capacity(count);
    for index in 0..count {
        let offset = read_u32(chunk, header_size + index * 4, true)? as usize;
        let at = strings_start
            .checked_add(offset)
            .filter(|at| *at < chunk.len())
            .ok_or_else(|| format!("Android XML: string {index} offset out of range"))?;
        let value = if utf8 {
            decode_utf8_string(chunk, at)?
        } else {
            decode_utf16_string(chunk, at)?
        };
        strings.push(value);
    }
    Ok(strings)
}

fn skip_len8(data: &[u8], at: usize) -> Result<(usize, usize), String> {
    let first = *data
        .get(at)
        .ok_or_else(|| "Android XML: truncated UTF-8 string length".to_string())?;
    if first & 0x80 != 0 {
        let second = *data
            .get(at + 1)
            .ok_or_else(|| "Android XML: truncated UTF-8 string length".to_string())?;
        Ok((((first as usize & 0x7F) << 8) | second as usize, at + 2))
    } else {
        Ok((first as usize, at + 1))
    }
}

fn decode_utf8_string(data: &[u8], at: usize) -> Result<String, String> {
    let (_chars, at) = skip_len8(data, at)?;
    let (bytes, at) = skip_len8(data, at)?;
    let end = at
        .checked_add(bytes)
        .filter(|end| *end <= data.len())
        .ok_or_else(|| "Android XML: UTF-8 string extends past end".to_string())?;
    let mut text = String::from_utf8_lossy(&data[at..end]).into_owned();
    if text.ends_with('\0') {
        text.pop();
    }
    Ok(text)
}

fn decode_utf16_string(data: &[u8], at: usize) -> Result<String, String> {
    let mut at = at;
    let first = read_u16(data, at, true)?;
    at += 2;
    let units = if first & 0x8000 != 0 {
        let second = read_u16(data, at, true)?;
        at += 2;
        (((first as usize & 0x7FFF) << 16) | second as usize).min(1_000_000)
    } else {
        first as usize
    };
    let byte_len = units
        .checked_mul(2)
        .ok_or_else(|| "Android XML: UTF-16 string length overflow".to_string())?;
    let end = at
        .checked_add(byte_len)
        .filter(|end| *end <= data.len())
        .ok_or_else(|| "Android XML: UTF-16 string extends past end".to_string())?;
    let mut code_units = Vec::with_capacity(units);
    let mut cursor = at;
    while cursor + 2 <= end {
        code_units.push(read_u16(data, cursor, true)?);
        cursor += 2;
    }
    while code_units.last() == Some(&0) {
        code_units.pop();
    }
    Ok(String::from_utf16_lossy(&code_units))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn push_u16(out: &mut Vec<u8>, value: u16) {
        out.extend_from_slice(&value.to_le_bytes());
    }
    fn push_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }
    fn chunk(kind: u16, header_size: u16, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        push_u16(&mut out, kind);
        push_u16(&mut out, header_size);
        push_u32(&mut out, (8 + body.len()) as u32);
        out.extend_from_slice(body);
        out
    }

    fn string_pool(strings: &[&str]) -> Vec<u8> {
        let mut blob = Vec::new();
        let mut offsets = Vec::new();
        for value in strings {
            offsets.push(blob.len() as u32);
            let bytes = value.as_bytes();
            assert!(bytes.len() < 128 && value.chars().count() < 128);
            blob.push(value.chars().count() as u8);
            blob.push(bytes.len() as u8);
            blob.extend_from_slice(bytes);
            blob.push(0);
        }
        while blob.len() % 4 != 0 {
            blob.push(0);
        }
        let header = 28usize;
        let strings_start = header + offsets.len() * 4;
        let mut body = Vec::new();
        push_u32(&mut body, strings.len() as u32);
        push_u32(&mut body, 0);
        push_u32(&mut body, UTF8_FLAG);
        push_u32(&mut body, strings_start as u32);
        push_u32(&mut body, 0);
        for offset in offsets {
            push_u32(&mut body, offset);
        }
        body.extend_from_slice(&blob);
        chunk(CHUNK_STRING_POOL, header as u16, &body)
    }

    fn resource_map(ids: &[u32]) -> Vec<u8> {
        let mut body = Vec::new();
        for id in ids {
            push_u32(&mut body, *id);
        }
        chunk(CHUNK_RESOURCE_MAP, 8, &body)
    }

    fn start_element(
        tag_index: u32,
        attrs: &[(u32, Option<u32>, AttrValue)],
        strings: &[&str],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        push_u32(&mut body, 1); // line number
        push_u32(&mut body, NO_INDEX); // comment
        push_u32(&mut body, NO_INDEX); // namespace
        push_u32(&mut body, tag_index);
        push_u16(&mut body, 20); // attributeStart
        push_u16(&mut body, 20); // attributeSize
        push_u16(&mut body, attrs.len() as u16);
        push_u16(&mut body, 0);
        push_u16(&mut body, 0);
        push_u16(&mut body, 0);
        for (name, _res_id, value) in attrs {
            push_u32(&mut body, NO_INDEX); // namespace
            push_u32(&mut body, *name);
            match value {
                AttrValue::Str(text) => {
                    let raw = strings.iter().position(|s| s == text).unwrap() as u32;
                    push_u32(&mut body, raw);
                    push_u16(&mut body, 8);
                    body.push(0);
                    body.push(0x03);
                    push_u32(&mut body, raw);
                }
                AttrValue::Int(number) => {
                    push_u32(&mut body, NO_INDEX);
                    push_u16(&mut body, 8);
                    body.push(0);
                    body.push(0x10);
                    push_u32(&mut body, *number as u32);
                }
                AttrValue::Bool(flag) => {
                    push_u32(&mut body, NO_INDEX);
                    push_u16(&mut body, 8);
                    body.push(0);
                    body.push(0x12);
                    push_u32(&mut body, u32::from(*flag));
                }
                AttrValue::Ref(id) => {
                    push_u32(&mut body, NO_INDEX);
                    push_u16(&mut body, 8);
                    body.push(0);
                    body.push(0x01);
                    push_u32(&mut body, *id);
                }
                AttrValue::Other(value) => {
                    push_u32(&mut body, NO_INDEX);
                    push_u16(&mut body, 8);
                    body.push(0);
                    body.push(0x11);
                    push_u32(&mut body, *value);
                }
            }
        }
        chunk(CHUNK_START_ELEMENT, 16, &body)
    }

    pub(crate) fn sample_manifest() -> Vec<u8> {
        // Attribute-name strings occupy the first indexes so the resource map
        // can map them to Android attribute IDs; the rest are tag/value strings.
        let strings = [
            "versionCode",
            "versionName",
            "minSdkVersion",
            "targetSdkVersion",
            "name",
            "label",
            "manifest",
            "package",
            "uses-sdk",
            "uses-permission",
            "application",
            "activity",
            "com.example.app",
            "1.2.3",
            "android.permission.INTERNET",
            "com.example.app.MainActivity",
            "Example App",
            ".App",
        ];
        let mut body = Vec::new();
        body.extend_from_slice(&string_pool(&strings));
        body.extend_from_slice(&resource_map(&[
            RES_VERSION_CODE,
            RES_VERSION_NAME,
            RES_MIN_SDK,
            RES_TARGET_SDK,
            RES_NAME,
            RES_LABEL,
        ]));
        // <manifest package="com.example.app" versionCode="42" versionName="1.2.3">
        body.extend_from_slice(&start_element(
            6,
            &[
                (7, None, AttrValue::Str("com.example.app".into())),
                (0, Some(RES_VERSION_CODE), AttrValue::Int(42)),
                (1, Some(RES_VERSION_NAME), AttrValue::Str("1.2.3".into())),
            ],
            &strings,
        ));
        // <uses-sdk minSdkVersion="21" targetSdkVersion="35"/>
        body.extend_from_slice(&start_element(
            8,
            &[
                (2, Some(RES_MIN_SDK), AttrValue::Int(21)),
                (3, Some(RES_TARGET_SDK), AttrValue::Int(35)),
            ],
            &strings,
        ));
        // <uses-permission android:name="android.permission.INTERNET"/>
        body.extend_from_slice(&start_element(
            9,
            &[(
                4,
                Some(RES_NAME),
                AttrValue::Str("android.permission.INTERNET".into()),
            )],
            &strings,
        ));
        // <application android:name=".App" android:label="Example App">
        body.extend_from_slice(&start_element(
            10,
            &[
                (4, Some(RES_NAME), AttrValue::Str(".App".into())),
                (5, Some(RES_LABEL), AttrValue::Str("Example App".into())),
            ],
            &strings,
        ));
        // <activity android:name="com.example.app.MainActivity"/>
        body.extend_from_slice(&start_element(
            11,
            &[(
                4,
                Some(RES_NAME),
                AttrValue::Str("com.example.app.MainActivity".into()),
            )],
            &strings,
        ));
        let mut out = Vec::new();
        push_u16(&mut out, 0x0003);
        push_u16(&mut out, 8);
        push_u32(&mut out, (8 + body.len()) as u32);
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn extracts_manifest_identity_sdk_permissions_and_components() {
        let manifest = parse(&sample_manifest()).expect("manifest");
        assert_eq!(manifest.package.as_deref(), Some("com.example.app"));
        assert_eq!(manifest.version_code, Some(42));
        assert_eq!(manifest.version_name.as_deref(), Some("1.2.3"));
        assert_eq!(manifest.min_sdk, Some(21));
        assert_eq!(manifest.target_sdk, Some(35));
        assert_eq!(manifest.application_name.as_deref(), Some(".App"));
        assert_eq!(manifest.application_label.as_deref(), Some("Example App"));
        assert_eq!(manifest.permissions, vec!["android.permission.INTERNET"]);
        assert_eq!(manifest.activities, vec!["com.example.app.MainActivity"]);
    }

    #[test]
    fn rejects_non_binary_and_truncated_inputs() {
        assert!(parse(b"<manifest/>").is_err());
        let mut bytes = sample_manifest();
        bytes.truncate(bytes.len() - 10);
        assert!(parse(&bytes).is_err());
    }
}
