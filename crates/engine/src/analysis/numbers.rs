mod measure;
mod report;
mod timeline;

pub use report::{Evidence, MeasuredValue, Outcome, Prose, Sample, Source, Unmeasured};

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use super::{Evidence, MeasuredValue, Outcome, Sample, Source};
    use crate::analysis::RecordingName;
    use crate::analysis::tests::{
        PLAYER, RELAY, STARTED, VOICE, facts, line, packet, prose, recording,
    };
    use crate::session::Measurement;
    use crate::session::Numbers;

    const STRAY: Ipv4Addr = Ipv4Addr::new(5, 5, 5, 5);
    const LONE: Ipv4Addr = Ipv4Addr::new(6, 6, 6, 6);
    const SILENT: Ipv4Addr = Ipv4Addr::new(7, 7, 7, 7);
    const FIRST: Ipv4Addr = Ipv4Addr::new(81, 2, 0, 1);
    const SECOND: Ipv4Addr = Ipv4Addr::new(81, 2, 0, 2);

    fn evening() -> String {
        recording(&[
            line(0, STARTED),
            line(1000, "note home"),
            packet(1100, "received", STRAY, 60),
            packet(1250, "sent", STRAY, 60),
            packet(1200, "received", STRAY, 60),
            packet(1300, "received", STRAY, 60),
            packet(1400, "received", LONE, 60),
            packet(2000, "sent", RELAY, 80),
            packet(2100, "received", RELAY, 80),
            packet(2200, "sent", RELAY, 80),
            packet(2900, "received", RELAY, 80),
            line(3000, "note party on"),
            packet(3100, "sent", VOICE, 120),
            packet(3120, "received", VOICE, 160),
            packet(3140, "sent", VOICE, 140),
            line(3500, "note party off"),
            line(4000, "note joining"),
            packet(4100, "sent", FIRST, 90),
            packet(4100, "sent", PLAYER, 90),
            packet(4150, "sent", SECOND, 90),
            packet(4200, "received", FIRST, 90),
            packet(4240, "sent", SECOND, 90),
            packet(4240, "received", SECOND, 90),
            packet(4250, "received", SECOND, 90),
            packet(4290, "sent", FIRST, 90),
            packet(4300, "received", FIRST, 90),
            packet(4400, "received", PLAYER, 90),
            packet(4900, "received", RELAY, 200),
            line(5000, "note playing"),
            packet(5100, "sent", RELAY, 200),
            packet(5200, "received", PLAYER, 90),
            packet(5300, "received", RELAY, 200),
            packet(5600, "sent", RELAY, 200),
            packet(5700, "received", PLAYER, 90),
            packet(6000, "received", PLAYER, 90),
            line(6500, "note idle"),
            packet(7500, "received", PLAYER, 90),
            line(8000, "note playing"),
            packet(8100, "received", PLAYER, 90),
            line(8500, "note friend left"),
            line(9000, "note home"),
            line(10_000, "closed 1"),
            line(10_000, "ended"),
        ])
    }

    fn outcome(name: Measurement) -> Outcome {
        found(&evening(), name)
    }

    fn of(sample: Sample, sources: usize, source: Source) -> Evidence {
        Evidence::Of {
            sample,
            sources,
            source,
        }
    }

    fn value(name: Measurement) -> Option<(MeasuredValue, usize, Evidence)> {
        match outcome(name) {
            Outcome::Measured {
                value,
                count,
                evidence,
            } => Some((value, count, evidence)),
            Outcome::NotMeasured(_) => None,
        }
    }

    #[test]
    fn measures_each_number_inside_the_runes_the_notes_mark() {
        let expected = [
            (
                Measurement::QuietAfter,
                MeasuredValue::Microseconds(500_000),
                2,
                of(Sample::Gaps, 1, Source::Players),
            ),
            (
                Measurement::LeftAfter,
                MeasuredValue::Microseconds(1_500_000),
                4,
                of(Sample::Gaps, 1, Source::Players),
            ),
            (
                Measurement::PacketsToShow,
                MeasuredValue::Packets(2),
                2,
                Evidence::UnlistedAtHome,
            ),
            (
                Measurement::StreamGap,
                MeasuredValue::Microseconds(300_000),
                2,
                of(Sample::Gaps, 1, Source::RelayStreams),
            ),
            (
                Measurement::StreamLasts,
                MeasuredValue::Microseconds(200_000),
                2,
                of(Sample::BurstLengths, 1, Source::CompanyAddresses),
            ),
            (
                Measurement::TogetherWithin,
                MeasuredValue::Microseconds(850_000),
                2,
                of(Sample::SilentPeers, 1, Source::Joins),
            ),
            (
                Measurement::TogetherCount,
                MeasuredValue::Peers(2),
                1,
                Evidence::Joins,
            ),
            (
                Measurement::VoiceSmallest,
                MeasuredValue::Bytes(120),
                3,
                Evidence::PartyChat,
            ),
            (
                Measurement::VoiceLargest,
                MeasuredValue::Bytes(160),
                3,
                Evidence::PartyChat,
            ),
        ];
        for (name, measured, count, counted) in expected {
            assert_eq!(value(name), Some((measured, count, counted)), "{name}");
        }
        assert_eq!(value(Measurement::RelayingAbove), None);
    }

    #[test]
    fn writes_the_section_the_session_model_reads() {
        let section = facts(&evening()).section(prose);
        assert!(section.starts_with(
            "## Session numbers\n\n- Recording: test.recording, 10.000000 s, 31 packets\n- Quiet after: 0.500000 s, from 2 Evidence(Of { sample: Gaps sources: 1 source: Players }), How(QuietAfter)\n"
        ), "{section}");
        assert!(
            section.contains(
                "\n- Together count: 2 peers, from 1 Evidence(Joins), How(TogetherCount)\n"
            )
        );
        assert!(section.contains(
            "\n- Voice smallest: 120 bytes, from 3 Evidence(PartyChat), How(VoiceSmallest)\n"
        ));
        assert!(section.contains(
            "\n- Packets to show: 2 packets, from 2 Evidence(UnlistedAtHome), How(PacketsToShow)\n"
        ));
        assert!(section.ends_with("\n- Relaying above: not measured, Unmeasured(NoRelaySign)\n"));
        assert_eq!(section.lines().count(), 13);
        for address in [PLAYER, RELAY, VOICE, STRAY, LONE, FIRST, SECOND] {
            assert!(!section.contains(&address.to_string()), "{address}");
        }
        let numbers = Numbers::read(&section).expect("the session model reads the section");
        assert_eq!(numbers.recording().length, Duration::from_secs(10));
        assert_eq!(numbers.recording().packets, 31);
        for (number, measured, microseconds, samples) in [
            (Measurement::QuietAfter, numbers.quiet_after(), 500_000, 2),
            (Measurement::LeftAfter, numbers.left_after(), 1_500_000, 4),
            (Measurement::StreamGap, numbers.stream_gap(), 300_000, 2),
            (Measurement::StreamLasts, numbers.stream_lasts(), 200_000, 2),
            (
                Measurement::TogetherWithin,
                numbers.together_within(),
                850_000,
                2,
            ),
        ] {
            assert_eq!(
                (measured.amount(), measured.samples()),
                (Duration::from_micros(microseconds), samples),
                "{number}"
            );
        }
        for (number, measured, amount, samples) in [
            (Measurement::PacketsToShow, numbers.packets_to_show(), 2, 2),
            (Measurement::TogetherCount, numbers.together_count(), 2, 1),
        ] {
            assert_eq!(
                (measured.amount(), measured.samples()),
                (amount, samples),
                "{number}"
            );
        }
        let voice = numbers.voice().expect("the recording measured party chat");
        assert_eq!(
            (
                (voice.smallest.amount(), voice.smallest.samples()),
                (voice.largest.amount(), voice.largest.samples())
            ),
            ((120, 3), (160, 3))
        );
        assert_eq!(numbers.relaying_above(), None);
    }

    #[test]
    fn reads_back_a_section_for_a_recording_with_no_time_or_packet() {
        let mut empty = facts(&evening());
        empty.observed = 0;
        empty.packets = 0;
        let section = empty.section(prose);
        assert!(
            section.starts_with(
                "## Session numbers\n\n- Recording: test.recording, 0.000000 s, 0 packets\n"
            ),
            "{section}"
        );
        let numbers = Numbers::read(&section).expect("a zero recording reads back");
        assert_eq!(numbers.recording().length, Duration::ZERO);
        assert_eq!(numbers.recording().packets, 0);
    }

    #[test]
    fn says_why_a_recording_without_markers_measures_nothing() {
        let text = recording(&[
            line(0, "started 1 this-pc 192.168.1.0/24 {D2C4A6E8}"),
            packet(100, "sent", PLAYER, 48),
            packet(200, "received", PLAYER, 48),
            packet(300, "received", RELAY, 48),
            packet(400, "received", VOICE, 48),
            line(1000, "closed 1"),
        ]);
        let section = facts(&text).section(prose);
        for expected in [
            "- Quiet after: not measured, Unmeasured(Nothing(Gaps))\n",
            "- Packets to show: not measured, Unmeasured(NoUnlistedAtHome)\n",
            "- Stream lasts: not measured, Unmeasured(NoStreamGap)\n",
            "- Together count: not measured, Unmeasured(NoRelayedJoin)\n",
            "- Voice largest: not measured, Unmeasured(NoPartyChat)\n",
        ] {
            assert!(section.contains(expected), "{expected}\n{section}");
        }
    }

    #[test]
    fn keeps_a_join_whole_when_party_chat_starts_inside_it() {
        let evening = evening().replace(
            "1793999004.400000 received",
            "1793999004.350000 note party on\n1793999004.400000 received",
        );
        assert!(evening.contains("note party on\n1793999004.4"));
        let measured = facts(&evening).measure();
        assert!(measured.contains(&(
            Measurement::TogetherCount,
            Outcome::Measured {
                value: MeasuredValue::Peers(2),
                count: 1,
                evidence: Evidence::Joins
            }
        )));
    }

    #[test]
    fn takes_the_relay_packet_from_the_playing_run_and_counts_a_peer_that_sent_before_the_join() {
        let evening = inserted(
            4000,
            "note joining",
            &format!(
                "{}{}{}{}",
                packet(3890, "sent", SILENT, 90),
                packet(3900, "sent", SILENT, 90),
                packet(4390, "received", SILENT, 90),
                packet(4400, "received", SILENT, 90)
            ),
        );
        assert_eq!(
            found(&evening, Measurement::TogetherWithin),
            Outcome::Measured {
                value: MeasuredValue::Microseconds(850_000),
                count: 3,
                evidence: of(Sample::SilentPeers, 1, Source::Joins)
            }
        );
        assert_eq!(
            found(&evening, Measurement::TogetherCount),
            Outcome::Measured {
                value: MeasuredValue::Peers(3),
                count: 1,
                evidence: Evidence::Joins
            }
        );
    }

    #[test]
    fn takes_the_last_packet_either_way_and_leaves_out_an_address_the_console_still_sends_to() {
        let text = recording(&[
            line(0, STARTED),
            line(1000, "note joining"),
            packet(1100, "sent", FIRST, 90),
            packet(1200, "received", FIRST, 90),
            packet(1300, "sent", FIRST, 90),
            packet(1400, "sent", SECOND, 90),
            packet(1500, "received", SECOND, 90),
            packet(1600, "sent", LONE, 90),
            packet(1700, "received", LONE, 90),
            line(2000, "note playing"),
            packet(2100, "sent", RELAY, 200),
            packet(2200, "received", RELAY, 200),
            packet(2500, "sent", LONE, 90),
            line(3000, "closed 1"),
        ]);
        assert_eq!(
            found(&text, Measurement::TogetherWithin),
            Outcome::Measured {
                value: MeasuredValue::Microseconds(800_000),
                count: 2,
                evidence: of(Sample::SilentPeers, 1, Source::Joins)
            }
        );
        assert_eq!(
            found(&text, Measurement::TogetherCount),
            Outcome::Measured {
                value: MeasuredValue::Peers(2),
                count: 1,
                evidence: Evidence::Joins
            }
        );
    }

    #[test]
    fn names_the_recording_only_when_its_name_holds_no_address() {
        let mut named = facts(&evening());
        for (name, kept) in [
            ("81.2.0.1.recording", None),
            ("lobby-81.2.0.1", None),
            ("2001:db8::1.recording", None),
            ("lobby-2001:4860:4860::8888", None),
            ("lobby\n- Quiet after: 1 s", None),
            ("", None),
            ("   ", None),
            ("ps5-evening-1.recording", Some("ps5-evening-1.recording")),
        ] {
            named.name = RecordingName::parse(name);
            assert_eq!(named.name.text(), kept, "{name}");
            let shown = kept.unwrap_or("UnnamedRecording");
            assert!(
                named
                    .section(prose)
                    .starts_with(&format!("## Session numbers\n\n- Recording: {shown}, ")),
                "{name}"
            );
        }
    }

    #[test]
    fn measures_no_join_without_a_playing_run_and_its_relay() {
        let text = recording(&[
            line(0, STARTED),
            line(1000, "note joining"),
            packet(1100, "sent", FIRST, 90),
            packet(1200, "received", FIRST, 90),
            line(2000, "note home"),
            line(3000, "note joining"),
            packet(3100, "sent", SECOND, 90),
            packet(3200, "received", SECOND, 90),
            line(4000, "note playing"),
            packet(4100, "received", RELAY, 90),
            packet(4200, "received", SECOND, 90),
            line(5000, "note joining"),
            packet(5100, "sent", FIRST, 90),
            packet(5200, "received", FIRST, 90),
            line(6000, "note playing"),
            packet(6100, "received", PLAYER, 90),
            line(6500, "note home"),
            packet(6600, "received", RELAY, 90),
            line(7000, "closed 1"),
        ]);
        let measured = facts(&text).measure();
        assert!(
            measured
                .iter()
                .any(|(name, outcome)| *name == Measurement::TogetherCount
                    && matches!(outcome, Outcome::NotMeasured(_)))
        );
    }

    fn found(text: &str, name: Measurement) -> Outcome {
        facts(text)
            .measure()
            .into_iter()
            .find(|(measured, _)| *measured == name)
            .map(|(_, outcome)| outcome)
            .expect("every name is measured")
    }

    fn inserted(before: u64, rest: &str, added: &str) -> String {
        let at = line(before, rest);
        let evening = evening();
        assert!(evening.contains(&at), "{at}");
        evening.replace(&at, &format!("{added}{at}"))
    }

    #[test]
    fn keeps_a_playing_run_whole_when_party_chat_starts_inside_it() {
        let evening = inserted(6500, "note idle", &line(5400, "note party on"));
        assert_eq!(
            found(&evening, Measurement::StreamGap),
            Outcome::Measured {
                value: MeasuredValue::Microseconds(300_000),
                count: 2,
                evidence: of(Sample::Gaps, 1, Source::RelayStreams)
            }
        );
    }

    #[test]
    fn counts_only_players_who_talk_both_ways() {
        let text = recording(&[
            line(0, STARTED),
            line(1000, "note playing"),
            packet(1100, "sent", PLAYER, 90),
            packet(1100, "sent", RELAY, 90),
            packet(1200, "received", PLAYER, 90),
            packet(1200, "received", RELAY, 90),
            packet(1200, "received", LONE, 90),
            packet(1400, "received", PLAYER, 90),
            packet(1900, "received", RELAY, 90),
            packet(2000, "received", LONE, 90),
            line(3000, "closed 1"),
        ]);
        assert_eq!(
            found(&text, Measurement::QuietAfter),
            Outcome::Measured {
                value: MeasuredValue::Microseconds(200_000),
                count: 1,
                evidence: of(Sample::Gaps, 1, Source::Players)
            }
        );
    }

    #[test]
    fn measures_no_silence_across_a_return_home() {
        let text = recording(&[
            line(0, STARTED),
            line(1000, "note playing"),
            packet(1100, "sent", PLAYER, 90),
            packet(1200, "received", PLAYER, 90),
            packet(1300, "received", PLAYER, 90),
            line(2000, "note home"),
            line(3000, "note playing"),
            packet(3500, "received", PLAYER, 90),
            line(4000, "closed 1"),
        ]);
        assert_eq!(
            found(&text, Measurement::LeftAfter),
            Outcome::Measured {
                value: MeasuredValue::Microseconds(100_000),
                count: 1,
                evidence: of(Sample::Gaps, 1, Source::Players)
            }
        );
    }

    #[test]
    fn measures_going_silent_together_only_from_addresses_the_model_counts_as_players() {
        let first = packet(4100, "sent", FIRST, 90);
        let evening = evening().replace(
            &first,
            &format!("{}{first}", packet(4050, "received", SILENT, 60)),
        );
        assert!(evening.contains("7.7.7.7"));
        assert_eq!(
            found(&evening, Measurement::TogetherCount),
            Outcome::Measured {
                value: MeasuredValue::Peers(2),
                count: 1,
                evidence: Evidence::Joins
            }
        );
        assert_eq!(
            found(&evening, Measurement::TogetherWithin),
            Outcome::Measured {
                value: MeasuredValue::Microseconds(850_000),
                count: 2,
                evidence: of(Sample::SilentPeers, 1, Source::Joins)
            }
        );
    }

    #[test]
    fn counts_together_only_from_addresses_with_the_packets_to_show_each_way() {
        let text = recording(&[
            line(0, STARTED),
            line(1000, "note home"),
            packet(1100, "sent", FIRST, 60),
            packet(1200, "received", FIRST, 60),
            line(2000, "note joining"),
            packet(2100, "sent", FIRST, 60),
            packet(2110, "sent", SECOND, 60),
            packet(2120, "sent", SILENT, 60),
            packet(2200, "received", FIRST, 60),
            packet(2210, "received", SECOND, 60),
            packet(2220, "received", SILENT, 60),
            packet(2300, "sent", FIRST, 60),
            packet(2310, "sent", SECOND, 60),
            packet(2400, "received", FIRST, 60),
            packet(2410, "received", SECOND, 60),
            line(3000, "note playing"),
            packet(3100, "sent", RELAY, 200),
            packet(3200, "received", RELAY, 200),
            line(4000, "closed 1"),
        ]);
        assert_eq!(
            found(&text, Measurement::PacketsToShow),
            Outcome::Measured {
                value: MeasuredValue::Packets(2),
                count: 1,
                evidence: Evidence::UnlistedAtHome
            }
        );
        assert_eq!(
            found(&text, Measurement::TogetherCount),
            Outcome::Measured {
                value: MeasuredValue::Peers(2),
                count: 1,
                evidence: Evidence::Joins
            }
        );
        assert_eq!(
            found(&text, Measurement::TogetherWithin),
            Outcome::Measured {
                value: MeasuredValue::Microseconds(700_000),
                count: 2,
                evidence: of(Sample::SilentPeers, 1, Source::Joins)
            }
        );
    }

    #[test]
    fn ends_party_chat_at_party_off() {
        let evening = inserted(4000, "note joining", &packet(3600, "received", VOICE, 40));
        assert_eq!(
            found(&evening, Measurement::VoiceSmallest),
            Outcome::Measured {
                value: MeasuredValue::Bytes(120),
                count: 3,
                evidence: Evidence::PartyChat
            }
        );
    }

    #[test]
    fn hears_nothing_at_the_moment_the_next_session_starts() {
        let evening = inserted(9000, "note home", &packet(9000, "received", FIRST, 90));
        assert_eq!(
            found(&evening, Measurement::TogetherCount),
            Outcome::Measured {
                value: MeasuredValue::Peers(2),
                count: 1,
                evidence: Evidence::Joins
            }
        );
    }
}
