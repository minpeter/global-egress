//! Coarse geographic prior for entry-to-exit routing before real latency samples exist.

use std::fmt;

/// Coarse geographic bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Region {
    Unknown,
    Africa,
    EastAsia,
    Europe,
    MiddleEast,
    NorthAmerica,
    Oceania,
    SouthAmerica,
    SouthAsia,
}

impl Region {
    /// Returns the canonical string slug matching the Go control API.
    pub fn as_str(self) -> &'static str {
        match self {
            Region::Unknown => "",
            Region::EastAsia => "east-asia",
            Region::SouthAsia => "south-asia",
            Region::Oceania => "oceania",
            Region::Europe => "europe",
            Region::MiddleEast => "middle-east",
            Region::Africa => "africa",
            Region::NorthAmerica => "north-america",
            Region::SouthAmerica => "south-america",
        }
    }
}

impl fmt::Display for Region {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Maps a two-letter country code to its coarse [`Region`].
pub fn region_of(country: &str) -> Region {
    match country.trim().to_ascii_lowercase().as_str() {
        "jp" | "hk" | "tw" | "kr" => Region::EastAsia,
        "sg" | "my" | "th" | "id" | "ph" | "vn" | "in" => Region::SouthAsia,
        "au" | "nz" => Region::Oceania,
        "al" | "at" | "be" | "bg" | "ch" | "cy" | "cz" | "de" | "dk" | "ee" | "es" | "fi"
        | "fr" | "gb" | "gr" | "hr" | "hu" | "ie" | "it" | "lt" | "lu" | "lv" | "md" | "nl"
        | "no" | "pl" | "pt" | "ro" | "rs" | "se" | "si" | "sk" | "ua" => Region::Europe,
        "il" | "tr" | "ae" => Region::MiddleEast,
        "za" | "ng" | "ke" => Region::Africa,
        "us" | "ca" | "mx" => Region::NorthAmerica,
        "ar" | "br" | "cl" | "co" | "pe" => Region::SouthAmerica,
        _ => Region::Unknown,
    }
}

const UNKNOWN_COST: u32 = 4;

/// Returns a unitless hop prior from `entry_country` to `exit_country`. Lower is better.
pub fn cost(entry_country: &str, exit_country: &str) -> u32 {
    use Region::*;
    match (region_of(entry_country), region_of(exit_country)) {
        (Unknown, _) | (_, Unknown) => UNKNOWN_COST,
        (EastAsia, EastAsia)
        | (SouthAsia, SouthAsia)
        | (Oceania, Oceania)
        | (Europe, Europe)
        | (MiddleEast, MiddleEast)
        | (Africa, Africa)
        | (NorthAmerica, NorthAmerica)
        | (SouthAmerica, SouthAmerica) => 0,
        (EastAsia, SouthAsia) | (SouthAsia, EastAsia) => 1,
        (EastAsia, Oceania) | (Oceania, EastAsia) => 2,
        (EastAsia, NorthAmerica) | (NorthAmerica, EastAsia) => 3,
        (EastAsia, MiddleEast) | (MiddleEast, EastAsia) => 4,
        (EastAsia, Europe) | (Europe, EastAsia) => 5,
        (EastAsia, SouthAmerica)
        | (SouthAmerica, EastAsia)
        | (EastAsia, Africa)
        | (Africa, EastAsia) => 6,
        (SouthAsia, Oceania) | (Oceania, SouthAsia) => 2,
        (SouthAsia, MiddleEast) | (MiddleEast, SouthAsia) => 3,
        (SouthAsia, Europe)
        | (Europe, SouthAsia)
        | (SouthAsia, NorthAmerica)
        | (NorthAmerica, SouthAsia) => 4,
        (SouthAsia, Africa) | (Africa, SouthAsia) => 5,
        (SouthAsia, SouthAmerica) | (SouthAmerica, SouthAsia) => 7,
        (Oceania, NorthAmerica) | (NorthAmerica, Oceania) => 4,
        (Oceania, Europe)
        | (Europe, Oceania)
        | (Oceania, MiddleEast)
        | (MiddleEast, Oceania)
        | (Oceania, SouthAmerica)
        | (SouthAmerica, Oceania) => 6,
        (Oceania, Africa) | (Africa, Oceania) => 7,
        (Europe, MiddleEast) | (MiddleEast, Europe) => 1,
        (Europe, Africa) | (Africa, Europe) => 2,
        (Europe, NorthAmerica) | (NorthAmerica, Europe) => 3,
        (Europe, SouthAmerica) | (SouthAmerica, Europe) => 5,
        (MiddleEast, Africa) | (Africa, MiddleEast) => 2,
        (MiddleEast, NorthAmerica) | (NorthAmerica, MiddleEast) => 4,
        (MiddleEast, SouthAmerica) | (SouthAmerica, MiddleEast) => 6,
        (Africa, NorthAmerica)
        | (NorthAmerica, Africa)
        | (Africa, SouthAmerica)
        | (SouthAmerica, Africa) => 5,
        (NorthAmerica, SouthAmerica) | (SouthAmerica, NorthAmerica) => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orders_regional_priors_sanely() {
        assert_eq!(cost("jp", "kr"), 0);
        assert!(cost("jp", "sg") < cost("jp", "de"));
        assert!(cost("nl", "de") < cost("nl", "jp"));
        assert_eq!(cost("xx", "jp"), UNKNOWN_COST);
        assert_eq!(cost("br", "jp"), 6);
        assert_eq!(cost("jp", "br"), 6);
    }

    #[test]
    fn cost_is_symmetric_for_every_region_pair() {
        let representatives = [
            (Region::Unknown, "xx"),
            (Region::Africa, "za"),
            (Region::EastAsia, "jp"),
            (Region::Europe, "de"),
            (Region::MiddleEast, "ae"),
            (Region::NorthAmerica, "us"),
            (Region::Oceania, "au"),
            (Region::SouthAmerica, "br"),
            (Region::SouthAsia, "sg"),
        ];

        for &(region, cc) in &representatives {
            assert_eq!(region_of(cc), region);
        }

        for &(ra, ca) in &representatives {
            for &(rb, cb) in &representatives {
                assert_eq!(
                    cost(ca, cb),
                    cost(cb, ca),
                    "asymmetric cost between {ra:?} ({ca}) and {rb:?} ({cb})"
                );
                if ra == Region::Unknown || rb == Region::Unknown {
                    assert_eq!(cost(ca, cb), UNKNOWN_COST);
                } else if ra == rb {
                    assert_eq!(cost(ca, cb), 0);
                } else {
                    assert!(cost(ca, cb) > 0);
                }
            }
        }
    }
}
