//! Shared task estimates. These are descriptive and confer no authority.
use super::*;

pub const FIELD: &str = "human_work";

#[derive(Debug, Default, PartialEq)]
pub enum Estimate<T> {
    #[default]
    Missing,
    Unknown,
    Known(T),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Estimate<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Option::<T>::deserialize(d)?.map_or(Self::Unknown, Self::Known))
    }
}
impl<T> Estimate<T> {
    pub fn known(&self) -> Option<&T> {
        match self {
            Self::Known(value) => Some(value),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    Authored,
    Estimated,
    Observed,
    Imported,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Interval {
    Day,
    Week,
    Month,
    Year,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recurrence {
    pub unit: Interval,
    pub interval: std::num::NonZeroU16,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Money {
    pub amount_minor: u64,
    pub currency: String,
    #[serde(default)]
    pub timing: Estimate<String>,
    #[serde(default)]
    pub confidence_percent: Estimate<u8>,
}

fn instant(value: &str) -> Option<DateTime<FixedOffset>> {
    if value.ends_with("-00:00") {
        return None;
    }
    DateTime::parse_from_rfc3339(value).ok()
}

impl Money {
    fn valid(&self) -> bool {
        self.amount_minor <= 9_007_199_254_740_991
            && self.currency.len() == 3
            && self.currency.bytes().all(|c| c.is_ascii_uppercase())
            && self.timing.known().is_none_or(|s| instant(s).is_some())
            && self
                .confidence_percent
                .known()
                .is_none_or(|score| *score <= 100)
    }
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanWork {
    pub version: u8,
    pub provenance: Provenance,
    #[serde(default)]
    pub difficulty: Estimate<u8>,
    #[serde(default)]
    pub cognitive_demand: Estimate<u8>,
    #[serde(default)]
    pub emotional_cost: Estimate<u8>,
    #[serde(default)]
    pub relative_reward: Estimate<u8>,
    #[serde(default)]
    pub activation_cost: Estimate<u8>,
    #[serde(default)]
    pub physical_effort: Estimate<u8>,
    #[serde(default)]
    pub social_effort: Estimate<u8>,
    #[serde(default)]
    pub context: Estimate<Vec<String>>,
    #[serde(default)]
    pub required_skills: Estimate<Vec<String>>,
    #[serde(default)]
    pub setup_minutes: Estimate<u32>,
    #[serde(default)]
    pub duration_minutes: Estimate<u32>,
    #[serde(default)]
    pub minimum_session_minutes: Estimate<u32>,
    #[serde(default)]
    pub interruptibility: Estimate<bool>,
    #[serde(default)]
    pub earliest_start: Estimate<String>,
    #[serde(default)]
    pub soft_deadline: Estimate<String>,
    #[serde(default)]
    pub hard_deadline: Estimate<String>,
    #[serde(default)]
    pub recurrence: Estimate<Recurrence>,
    #[serde(default)]
    pub delay_consequences: Estimate<Vec<String>>,
    #[serde(default)]
    pub monetary_cost: Estimate<Money>,
    #[serde(default)]
    pub expected_return: Estimate<Money>,
}

impl HumanWork {
    pub fn parse(value: &Value) -> Option<Self> {
        let work = Self::deserialize(value).ok()?;
        if work.version != 1 {
            return None;
        }
        for score in [&work.difficulty, &work.cognitive_demand] {
            if score.known().is_some_and(|s| !(1..=10).contains(s)) {
                return None;
            }
        }
        for score in [
            &work.emotional_cost,
            &work.relative_reward,
            &work.physical_effort,
            &work.social_effort,
            &work.activation_cost,
        ] {
            if score.known().is_some_and(|s| *s > 10) {
                return None;
            }
        }
        for tags in [
            &work.context,
            &work.required_skills,
            &work.delay_consequences,
        ] {
            if tags.known().is_some_and(|ids| {
                ids.len() > 32 || ids.iter().any(|id| tixology::validate_id(id).is_err())
            }) {
                return None;
            }
        }
        for minutes in [
            &work.setup_minutes,
            &work.duration_minutes,
            &work.minimum_session_minutes,
        ] {
            if minutes.known().is_some_and(|m| *m > 525_600) {
                return None;
            }
        }
        if let (Some(minimum), Some(total)) = (
            work.minimum_session_minutes.known(),
            work.duration_minutes.known(),
        ) && minimum > total
        {
            return None;
        }
        let mut previous = None;
        for boundary in [
            &work.earliest_start,
            &work.soft_deadline,
            &work.hard_deadline,
        ] {
            if let Some(value) = boundary.known() {
                let at = instant(value)?;
                if previous.is_some_and(|p| p > at) {
                    return None;
                }
                previous = Some(at);
            }
        }
        for money in [&work.monetary_cost, &work.expected_return] {
            if money.known().is_some_and(|m| !m.valid()) {
                return None;
            }
        }
        Some(work)
    }
}

pub(crate) fn validate(document: &Value, previous: Option<&Value>) -> Result<(), Failure> {
    let Some(value) = document.get(FIELD) else {
        return Ok(());
    };
    if previous.is_some_and(|old| {
        old.get(FIELD) == Some(value) && old.get(VERSION_KEY) == document.get(VERSION_KEY)
    }) {
        return Ok(());
    }
    if matches!(schema(document), Schema::Unsupported(_)) {
        return Err(Failure::bad_request(
            "unsupported ticket schema version for human_work",
        ));
    }
    HumanWork::parse(value)
        .map(|_| ())
        .ok_or_else(|| Failure::bad_request("invalid human_work v1 task estimates"))
}
