const DAYS_FROM_THE_YEAR_ZERO_TO_THE_EPOCH: i64 = 719_468;
const DAYS_PER_ERA: i64 = 146_097;
const YEARS_PER_ERA: i64 = 400;
const DAYS_PER_YEAR: i64 = 365;
const MONTHS_PER_YEAR: i64 = 12;

pub(crate) const SECONDS_PER_MINUTE: i64 = 60;
const MINUTES_PER_HOUR: i64 = 60;
pub(crate) const SECONDS_PER_HOUR: i64 = SECONDS_PER_MINUTE * MINUTES_PER_HOUR;
pub(crate) const SECONDS_PER_DAY: i64 = 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Date {
    pub year: i64,
    pub month: u8,
    pub day: u8,
}

#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the algorithm returns a month from 1 to 12 and a day from 1 to 31"
)]
pub(crate) fn date_of_days(days_since_epoch: i64) -> Date {
    let days = days_since_epoch.saturating_add(DAYS_FROM_THE_YEAR_ZERO_TO_THE_EPOCH);
    let era = days.div_euclid(DAYS_PER_ERA);
    let day_of_era = days.rem_euclid(DAYS_PER_ERA);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    Date {
        year: year_of_era + era * YEARS_PER_ERA + i64::from(month <= 2),
        month: month as u8,
        day: day as u8,
    }
}

#[must_use]
pub(crate) fn days_of_date(date: Date) -> i64 {
    let Date { year, month, day } = date;
    let month = i64::from(month);
    let day = i64::from(day);
    let shifted_year = year - i64::from(month <= 2);
    let era = shifted_year.div_euclid(YEARS_PER_ERA);
    let year_of_era = shifted_year - era * YEARS_PER_ERA;
    let month_from_march = (month + 9) % MONTHS_PER_YEAR;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era =
        year_of_era * DAYS_PER_YEAR + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * DAYS_PER_ERA + day_of_era - DAYS_FROM_THE_YEAR_ZERO_TO_THE_EPOCH
}

#[cfg(test)]
mod tests {
    use super::{Date, date_of_days, days_of_date};

    fn date(year: i64, month: u8, day: u8) -> Date {
        Date { year, month, day }
    }

    #[test]
    fn each_day_rounds_back_to_its_own_date() {
        for days in [-25_000, -1, 0, 1, 19_782, 19_783] {
            assert_eq!(days_of_date(date_of_days(days)), days, "{days}");
        }
    }

    #[test]
    fn names_the_epoch_a_leap_day_and_a_day_from_march() {
        assert_eq!(date_of_days(0), date(1970, 1, 1));
        assert_eq!(days_of_date(date(1970, 1, 1)), 0);
        assert_eq!(date_of_days(19_782), date(2024, 2, 29));
        assert_eq!(days_of_date(date(2024, 2, 29)), 19_782);
        assert_eq!(date_of_days(19_783), date(2024, 3, 1));
        assert_eq!(days_of_date(date(2024, 3, 1)), 19_783);
        assert_eq!(date_of_days(-1), date(1969, 12, 31));
    }

    #[test]
    fn names_the_century_and_four_hundred_year_boundaries() {
        assert_eq!(date_of_days(11_016), date(2000, 2, 29));
        assert_eq!(days_of_date(date(2000, 2, 29)), 11_016);
        assert_eq!(date_of_days(47_541), date(2100, 3, 1));
        assert_eq!(days_of_date(date(2100, 3, 1)), 47_541);
        assert_eq!(date_of_days(-25_508), date(1900, 3, 1));
        assert_eq!(days_of_date(date(1900, 3, 1)), -25_508);
    }
}
