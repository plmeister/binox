use super::*;

#[derive(Clone)]
pub(super) struct RowData {
    pub(super) depth: usize,
    pub(super) offset: u64,
    pub(super) size: u64,
    pub(super) selection: Option<(u64, u64)>,
    pub(super) type_name: String,
    pub(super) name: String,
    pub(super) display: String,
    pub(super) reference: Option<(ReferenceSpace, u64, Option<u64>)>,
    pub(super) truncated: bool,
    pub(super) error: Option<String>,
}

pub(super) fn collect_rows(fields: &[ParsedField], depth: usize, file_len: u64, out: &mut Vec<RowData>) {
    for field in fields {
        out.push(RowData {
            depth,
            offset: field.offset,
            size: field.size,
            selection: field.selection_range(file_len),
            type_name: field.type_name.clone(),
            name: field.name.clone(),
            display: field.display.clone(),
            reference: field
                .reference
                .as_ref()
                .map(|reference| (reference.space, reference.target, reference.resolved_offset)),
            truncated: field.truncated,
            error: field.error.clone(),
        });
        if !field.children.is_empty() {
            collect_rows(&field.children, depth + 1, file_len, out);
        }
    }
}
