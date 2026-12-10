// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Reuse the existing complete Password/CombinedPipeline business fixture.
use super::*;

#[test]
#[ignore = "Sync Password CombinedPipeline success with observed nonempty initial prefix; three repetitions"]
fn core_socks_sync_password_combined_pipeline_has_actual_prefix() -> io::Result<()> {
    for repeat in 0..REPEATS {
        run_business(
            BusinessCase {
                label: "sync-password-combined-pipeline-observed",
                auth: Authentication::Password,
                wire: Wire::CombinedPipeline,
                banner: false,
                configured: false,
                mode: Some(CoreSocksExecutionMode::Sync),
            },
            repeat,
        )?;
    }
    Ok(())
}
