use crate::recording::Marker;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Activity {
    Home,
    Joining,
    Playing,
    Idle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Segment {
    pub(super) start: u64,
    pub(super) activity: Option<Activity>,
    pub(super) is_party_on: bool,
    pub(super) region: usize,
    pub(super) run: usize,
}

pub(super) fn segments(notes: &[(u64, String)]) -> Vec<Segment> {
    let mut sorted_notes: Vec<_> = notes.iter().collect();
    sorted_notes.sort_by_key(|(time, _)| *time);
    let mut current = Segment {
        start: 0,
        activity: None,
        is_party_on: false,
        region: 0,
        run: 0,
    };
    let mut segments = vec![current];
    for (time, note) in sorted_notes {
        let previous = current;
        match Marker::named(note) {
            Some(Marker::Home) => current.activity = Some(Activity::Home),
            Some(Marker::Joining) => current.activity = Some(Activity::Joining),
            Some(Marker::Playing) => current.activity = Some(Activity::Playing),
            Some(Marker::Idle) => current.activity = Some(Activity::Idle),
            Some(Marker::PartyOn) => current.is_party_on = true,
            Some(Marker::PartyOff) => current.is_party_on = false,
            None => continue,
        }
        current.start = *time;
        if !(is_in_play(previous.activity) && is_in_play(current.activity)) {
            current.region = current.region.saturating_add(1);
        }
        if previous.activity != current.activity {
            current.run = current.run.saturating_add(1);
        }
        segments.push(current);
    }
    segments
}

pub(super) fn is_in_play(activity: Option<Activity>) -> bool {
    matches!(activity, Some(Activity::Playing | Activity::Idle))
}

pub(super) struct Timeline {
    pub(super) segments: Vec<Segment>,
}

impl Timeline {
    pub(super) fn segment(&self, time: u64) -> Option<&Segment> {
        self.segments.get(
            self.segments
                .partition_point(|segment| segment.start <= time)
                .saturating_sub(1),
        )
    }

    pub(super) fn run(&self, time: u64) -> Option<usize> {
        self.segment(time).map(|segment| segment.run)
    }

    pub(super) fn runs(&self) -> Vec<Span> {
        let mut runs: Vec<Span> = Vec::new();
        for segment in &self.segments {
            match runs.last_mut() {
                Some(last) if last.number == segment.run => {}
                _ => {
                    if let Some(last) = runs.last_mut() {
                        last.end = Some(segment.start);
                    }
                    runs.push(Span {
                        number: segment.run,
                        activity: segment.activity,
                        start: segment.start,
                        end: None,
                    });
                }
            }
        }
        runs
    }

    pub(super) fn is_activity(&self, time: u64, activity: Activity) -> bool {
        self.segment(time)
            .is_some_and(|segment| segment.activity == Some(activity))
    }
}

#[derive(Clone, Copy)]
pub(super) struct Span {
    pub(super) number: usize,
    pub(super) activity: Option<Activity>,
    pub(super) start: u64,
    pub(super) end: Option<u64>,
}
