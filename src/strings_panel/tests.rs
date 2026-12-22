use super::actions::parse_tags;
use super::{hit_matches, truncate};
use crate::strings::{self, StringFormat, StringHit};

fn hit(value: &str, format: StringFormat, offset: u64) -> StringHit {
    StringHit {
        offset,
        length: value.len() as u64,
        format,
        value: value.to_string(),
        tags: strings::classify(value),
    }
}

#[test]
fn filter_matches_value_tag_format_and_offset() {
    let h = hit("https://example.com", StringFormat::Ascii, 0x1234);
    assert!(hit_matches(&h, "example"));
    assert!(hit_matches(&h, "url"));
    assert!(hit_matches(&h, "ascii"));
    assert!(hit_matches(&h, "1234"));
    assert!(hit_matches(&h, "00001234"));
    assert!(hit_matches(&h, "0x1234"));
    assert!(hit_matches(&h, "4660"));
    assert!(!hit_matches(&h, "utf-16"));
}

#[test]
fn tag_input_splits_and_trims() {
    assert_eq!(parse_tags(" config, user ,, "), ["config", "user"]);
    assert!(parse_tags("  , ").is_empty());
}

#[test]
fn truncate_adds_ellipsis() {
    assert_eq!(truncate("abcdef", 3), "abc…");
    assert_eq!(truncate("abc", 3), "abc");
}
