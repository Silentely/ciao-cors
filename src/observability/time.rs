//! UTC 时间与相对时间辅助函数。

use std::time::{SystemTime, UNIX_EPOCH};

pub fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// 将 Unix 毫秒时间戳格式化为 JavaScript `Date#toISOString()` 形式。
pub fn format_iso8601(millis: u64) -> String {
    let total_seconds = millis / 1000;
    let milliseconds = millis % 1000;
    let days = (total_seconds / 86_400) as i64;
    let seconds_of_day = total_seconds % 86_400;
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{milliseconds:03}Z")
}

pub fn iso8601_now() -> String {
    format_iso8601(unix_millis())
}

/// Howard Hinnant 的 civil-from-days 算法（以 1970-01-01 为第 0 天）。
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_piece = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_piece + 2) / 5 + 1;
    let month = if month_piece < 10 {
        month_piece + 3
    } else {
        month_piece - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::{format_iso8601, unix_millis};

    #[test]
    fn formats_unix_epoch_and_known_timestamp() {
        assert_eq!(format_iso8601(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_iso8601(1_700_000_000_000),
            "2023-11-14T22:13:20.000Z"
        );
        assert_eq!(
            format_iso8601(1_700_000_000_123),
            "2023-11-14T22:13:20.123Z"
        );
    }

    #[test]
    fn current_timestamp_has_expected_shape() {
        let now = unix_millis();
        assert!(now > 1_700_000_000_000);
        let formatted = format_iso8601(now);
        assert!(formatted.ends_with('Z'));
        assert_eq!(formatted.len(), 24);
    }
}
