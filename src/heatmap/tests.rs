//! Tests for the heatmap computation and colour helpers.

use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon_entropy(b"AAAA"), 0.0);
        assert!((shannon_entropy(&[0, 1, 2, 3, 4, 5, 6, 7]) - 3.0).abs() < 1e-4);
        let all: Vec<u8> = (0..=255u8).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-4);
        assert_eq!(shannon_entropy(&[]), 0.0);
    }

    #[test]
    fn value_mode_maps_bytes_to_brightness() {
        let map = build_heatmap(&[0, 128, 255], 0, 3, MapMode::Value, 32, None);
        assert_eq!(map.width, 3);
        assert_eq!(map.height, 1);
        assert_eq!(&map.rgba[0..4], &[0, 0, 0, 255]);
        assert_eq!(&map.rgba[4..8], &[128, 128, 128, 255]);
        assert_eq!(&map.rgba[8..12], &[255, 255, 255, 255]);
    }

    #[test]
    fn bits_mode_counts_set_bits() {
        let map = build_heatmap(&[0x00, 0xFF, 0x0F], 0, 3, MapMode::Bits, 32, None);
        assert_eq!(&map.rgba[0..4], &[0, 0, 0, 255]);
        assert_eq!(&map.rgba[4..8], &[255, 255, 255, 255]);
        assert_eq!(&map.rgba[8..12], &[128, 128, 128, 255]);
    }

    #[test]
    fn nibbles_high_nibble_changes_hue() {
        // 0xF0 (magenta-ish high intensity) vs 0x10 (dimmer different hue).
        let map = build_heatmap(&[0xF0, 0x1F], 0, 2, MapMode::Nibbles, 32, None);
        assert_ne!(&map.rgba[0..3], &map.rgba[4..7]);
    }

    #[test]
    fn entropy_mode_covers_windows_and_reports_stats() {
        let mut data = vec![0x41u8; 64];
        data.extend((0..64u8).cycle().take(64));
        let map = build_heatmap(&data, 0, data.len() as u64, MapMode::Entropy, 16, None);
        let stats = map.stats.unwrap();
        assert_eq!(stats.window, 16);
        assert_eq!(stats.units, 8);
        assert!(stats.min < 1.0);
        assert!(stats.max > 3.0);
        assert_eq!(map.bytes_per_pixel, 16);
        assert_eq!(map.width, 8);
        assert_eq!(map.height, 1);
        assert_eq!(map.rgba.len(), map.width * map.height * 4);
    }

    #[test]
    fn regions_mark_code_and_strings() {
        let slice = b"hello\x01\x02\x03\x04world!!!!";
        let map = region_map(slice, 0, &[]);
        assert_eq!(map[0], RegionClass::Strings as u8);
        assert_eq!(map[5], RegionClass::Unknown as u8);
        let h = build_heatmap(
            slice,
            0,
            slice.len() as u64,
            MapMode::Regions,
            32,
            Some(&map),
        );
        assert_eq!(h.width, slice.len());
        assert_eq!(h.regions[RegionClass::Strings as usize], 14);
        assert_eq!(h.rgba[0..3], RegionClass::Strings.color());
    }

    #[test]
    fn short_maps_wrap_to_a_landscape_grid() {
        let data = vec![0x41u8; 327_678];
        let map = build_heatmap(&data, 0, data.len() as u64, MapMode::Entropy, 64, None);
        assert_eq!(map.width * map.height >= 5120, true);
        assert!(map.height >= 48, "height {} width {}", map.height, map.width);
        assert!(map.width < IMAGE_WIDTH);
        assert_eq!(map.rgba.len(), map.width * map.height * 4);
    }

    #[test]
    fn large_input_is_downsampled_to_max_pixels() {
        let data = vec![0x55u8; MAX_PIXELS * 2];
        let map = build_heatmap(&data, 0, data.len() as u64, MapMode::Value, 32, None);
        assert_eq!(map.bytes_per_pixel, 2);
        assert!(map.width <= IMAGE_WIDTH);
        assert!(map.width * map.height <= MAX_PIXELS);
        assert_eq!(map.covered, (MAX_PIXELS * 2) as u64);
        assert_eq!(map.rgba.len(), map.width * map.height * 4);
    }
