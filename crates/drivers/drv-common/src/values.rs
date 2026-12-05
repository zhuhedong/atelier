//! Canonical `DbValue` text formats shared by all drivers (plan §2.5):
//! `Date` = `YYYY-MM-DD`, `Time` = `HH:MM:SS[.ffffff]`,
//! `Timestamp` = `YYYY-MM-DDTHH:MM:SS[.ffffff]` plus `Z` / `±HH:MM` when the value has a zone,
//! `Uuid` = lowercase hyphenated.

use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Timelike, Utc};

/// `YYYY-MM-DD` from raw parts (also valid for MySQL zero dates such as `0000-00-00`).
pub fn fmt_date_parts(year: i32, month: u32, day: u32) -> String {
    format!("{year:04}-{month:02}-{day:02}")
}

/// `HH:MM:SS[.ffffff]` from raw parts; fraction omitted when `micros == 0`. `hours` may exceed 23
/// (MySQL `TIME` intervals); callers prefix `-` for negative intervals.
pub fn fmt_time_parts(hours: u32, minutes: u32, seconds: u32, micros: u32) -> String {
    if micros == 0 {
        format!("{hours:02}:{minutes:02}:{seconds:02}")
    } else {
        format!("{hours:02}:{minutes:02}:{seconds:02}.{micros:06}")
    }
}

/// `YYYY-MM-DDTHH:MM:SS[.ffffff]` from raw parts (no zone suffix).
pub fn fmt_timestamp_parts(
    (year, month, day): (i32, u32, u32),
    (hours, minutes, seconds, micros): (u32, u32, u32, u32),
) -> String {
    format!(
        "{}T{}",
        fmt_date_parts(year, month, day),
        fmt_time_parts(hours, minutes, seconds, micros)
    )
}

fn micros_of(t: &impl Timelike) -> u32 {
    // Leap seconds are encoded as nanosecond >= 1e9.
    (t.nanosecond() % 1_000_000_000) / 1_000
}

pub fn fmt_date(d: NaiveDate) -> String {
    fmt_date_parts(d.year(), d.month(), d.day())
}

pub fn fmt_time(t: NaiveTime) -> String {
    fmt_time_parts(t.hour(), t.minute(), t.second(), micros_of(&t))
}

/// Zone-less timestamp.
pub fn fmt_timestamp(dt: NaiveDateTime) -> String {
    format!("{}T{}", fmt_date(dt.date()), fmt_time(dt.time()))
}

/// Zoned timestamp in its own offset: `…Z` for UTC, otherwise `…±HH:MM` (`±HH:MM:SS` if needed).
pub fn fmt_timestamp_tz<Tz: TimeZone>(dt: &DateTime<Tz>) -> String {
    let fixed = dt.fixed_offset();
    let secs = fixed.offset().local_minus_utc();
    let suffix = if secs == 0 {
        "Z".to_string()
    } else {
        let sign = if secs < 0 { '-' } else { '+' };
        let abs = secs.unsigned_abs();
        let (h, m, s) = (abs / 3600, (abs % 3600) / 60, abs % 60);
        if s == 0 {
            format!("{sign}{h:02}:{m:02}")
        } else {
            format!("{sign}{h:02}:{m:02}:{s:02}")
        }
    };
    format!("{}{suffix}", fmt_timestamp(fixed.naive_local()))
}

/// UTC timestamp (`…Z`) from Unix epoch milliseconds; `None` when out of range.
pub fn fmt_timestamp_utc_millis(ms: i64) -> Option<String> {
    Utc.timestamp_millis_opt(ms)
        .single()
        .map(|dt| fmt_timestamp_tz(&dt))
}

/// UTC timestamp (`…Z`) from Unix epoch microseconds; `None` when out of range.
pub fn fmt_timestamp_utc_micros(us: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp_micros(us).map(|dt| fmt_timestamp_tz(&dt))
}

/// Lowercase hyphenated UUID text from its 16 raw bytes.
pub fn fmt_uuid(b: &[u8; 16]) -> String {
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::FixedOffset;

    #[test]
    fn canonical_formats() {
        let d = NaiveDate::from_ymd_opt(2024, 3, 9).unwrap();
        assert_eq!(fmt_date(d), "2024-03-09");
        assert_eq!(fmt_date_parts(0, 0, 0), "0000-00-00");
        let t = NaiveTime::from_hms_micro_opt(7, 5, 3, 120).unwrap();
        assert_eq!(fmt_time(t), "07:05:03.000120");
        assert_eq!(
            fmt_time(NaiveTime::from_hms_opt(23, 59, 59).unwrap()),
            "23:59:59"
        );
        assert_eq!(fmt_time_parts(838, 59, 59, 0), "838:59:59");
        let dt = d.and_time(t);
        assert_eq!(fmt_timestamp(dt), "2024-03-09T07:05:03.000120");
        assert_eq!(
            fmt_timestamp_parts((2024, 3, 9), (7, 5, 3, 0)),
            "2024-03-09T07:05:03"
        );
        let nanos = d.and_time(NaiveTime::from_hms_nano_opt(0, 0, 0, 999_999_999).unwrap());
        assert_eq!(fmt_timestamp(nanos), "2024-03-09T00:00:00.999999");
    }

    #[test]
    fn zoned_timestamps() {
        assert_eq!(
            fmt_timestamp_utc_millis(1_700_000_000_000).unwrap(),
            "2023-11-14T22:13:20Z"
        );
        assert_eq!(
            fmt_timestamp_utc_millis(1_700_000_000_123).unwrap(),
            "2023-11-14T22:13:20.123000Z"
        );
        assert_eq!(
            fmt_timestamp_utc_micros(1).unwrap(),
            "1970-01-01T00:00:00.000001Z"
        );
        let east8 = FixedOffset::east_opt(8 * 3600).unwrap();
        let dt = east8.with_ymd_and_hms(2024, 1, 2, 3, 4, 5).unwrap();
        assert_eq!(fmt_timestamp_tz(&dt), "2024-01-02T03:04:05+08:00");
        let west = FixedOffset::west_opt(3 * 3600 + 30 * 60).unwrap();
        let dt = west.with_ymd_and_hms(2024, 1, 2, 3, 4, 5).unwrap();
        assert_eq!(fmt_timestamp_tz(&dt), "2024-01-02T03:04:05-03:30");
    }

    #[test]
    fn uuid_text() {
        let b = [
            0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44,
            0x00, 0x00,
        ];
        assert_eq!(fmt_uuid(&b), "550e8400-e29b-41d4-a716-446655440000");
    }
}
