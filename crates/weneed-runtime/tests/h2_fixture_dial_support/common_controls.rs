// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(test)]
mod cold_return_controls {
    use super::*;
    fn config(role: &str, scenario: &str) -> Config {
        Config::parse(
            &[
                "--role",
                role,
                "--mode",
                "packet-up",
                "--client-mode",
                "sync",
                "--concurrency",
                if scenario == "return" { "1000" } else { "1" },
                "--waves",
                "1",
                "--payload-bytes",
                "4096",
                "--scenario",
                scenario,
            ]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>(),
        )
        .unwrap()
    }
    #[test]
    fn p01_return_has_nine_disjoint_cohorts_and_3006_ordinals() {
        let config = config("generator", "return");
        let expected = [
            (0, 1),
            (1, 1000),
            (1001, 1),
            (1002, 1),
            (1003, 1000),
            (2003, 1),
            (2004, 1),
            (2005, 1000),
            (3005, 1),
        ];
        assert_eq!(config.sessions(), 3006);
        assert_eq!(config.cohort_count(), 9);
        for (index, (first, count)) in expected.into_iter().enumerate() {
            assert_eq!(config.cohort(index), (first, count));
            for ordinal in first..first + count {
                assert_eq!(config.wave_of(ordinal), index);
            }
        }
    }
    #[test]
    fn phase_slot_stays_busy_until_completion_and_rejects_wrong_scope_or_bounds() {
        let client = config("client", "return");
        let control = Control::default();
        assert!(
            control
                .enqueue(&client, "CHECKPOINT|id=0|completed=0")
                .is_ok()
        );
        assert!(
            control
                .enqueue(&client, "CHECKPOINT|id=1|completed=1")
                .is_err()
        );
        assert!(matches!(
            control.take_command(),
            Some(PhaseCommand::Checkpoint {
                id: 0,
                completed: 0
            })
        ));
        assert!(control.has_active_command());
        assert!(
            control
                .enqueue(&client, "CHECKPOINT|id=1|completed=1")
                .is_err()
        );
        control.complete_command();
        assert!(!control.has_active_command());
        assert!(
            control
                .enqueue(&client, "CHECKPOINT|id=32|completed=0")
                .is_err()
        );
        assert!(
            control
                .enqueue(&client, "CHECKPOINT|id=0|completed=3007")
                .is_err()
        );
        assert!(control.enqueue(&client, "COHORT|index=0").is_err());
        assert!(
            control
                .enqueue(&config("generator", "return"), "COHORT|index=9")
                .is_err()
        );
        assert!(
            control
                .enqueue(&config("generator", "cold"), "COHORT|index=0")
                .is_err()
        );
        assert!(
            control
                .enqueue(&client, "CHECKPOINT|id=1|completed=1")
                .is_ok()
        );
    }
}
