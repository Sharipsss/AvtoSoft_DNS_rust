//! Select a usable profile/adapter without treating the default-adapter probe as definitive.
pub(super) struct Candidate<P> {
    pub profile: P,
    pub description: String,
    pub capability: Option<i32>,
}

pub(super) struct Selected<P, A, M> {
    pub profile: P,
    pub target: Option<A>,
    pub manager: M,
}

pub(super) fn select<P: Clone, A: Clone, M>(
    candidates: &[Candidate<P>],
    mut adapters: impl FnMut() -> Result<Vec<A>, String>,
    mut open: impl FnMut(&P, Option<&A>) -> Result<M, String>,
    mut log: impl FnMut(&str),
) -> Result<Selected<P, A, M>, String> {
    let mut order: Vec<_> = candidates.iter().collect();
    // Prefer profiles Windows explicitly supports, keeping its default first among equals.
    order.sort_by_key(|candidate| candidate.capability != Some(0));
    let mut targets = None;
    let mut last_error = "No eligible Internet connection profiles".to_owned();
    for candidate in order {
        if !matches!(candidate.capability, Some(0 | 2 | 6) | None) {
            last_error = format!(
                "{}: capability {:?}",
                candidate.description, candidate.capability
            );
            log(&format!("Skipping restricted profile: {last_error}"));
            continue;
        }
        // Automatic selection can disagree with a working manual hotspot. Try
        // explicit physical Wi-Fi adapters too; creation/start still enforce OS restrictions.
        let explicit_first = candidate.capability != Some(0);
        for explicit in [explicit_first, !explicit_first] {
            if explicit && targets.is_none() {
                targets = Some(match adapters() {
                    Ok(targets) => targets,
                    Err(error) => {
                        log(&format!("Cannot enumerate hotspot targets: {error}"));
                        Vec::new()
                    }
                });
            }
            let choices: Vec<_> = if explicit {
                targets.as_ref().unwrap().iter().map(Some).collect()
            } else {
                vec![None]
            };
            for target in choices {
                match open(&candidate.profile, target) {
                    Ok(manager) => {
                        return Ok(Selected {
                            profile: candidate.profile.clone(),
                            target: target.cloned(),
                            manager,
                        });
                    }
                    Err(error) => {
                        last_error = format!("{}: {error}", candidate.description);
                        log(&format!("Hotspot manager attempt failed: {last_error}"));
                    }
                }
            }
        }
    }
    Err(format!(
        "Cannot select Mobile Hotspot connection: {last_error}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(name: &'static str, capability: i32) -> Candidate<&'static str> {
        Candidate {
            profile: name,
            description: name.into(),
            capability: Some(capability),
        }
    }

    #[test]
    fn supported_alternative_is_used_when_default_profile_reports_hardware_limitation() {
        let profiles = [candidate("default", 2), candidate("ethernet", 0)];
        let selected = select(
            &profiles,
            || -> Result<Vec<()>, String> {
                panic!("supported default selection needs no adapter enumeration")
            },
            |profile, target| {
                assert_eq!(*profile, "ethernet");
                assert!(target.is_none());
                Ok(())
            },
            |_| {},
        )
        .unwrap();
        assert_eq!(selected.profile, "ethernet");
    }

    #[test]
    fn hardware_probe_failure_can_use_an_explicit_wifi_adapter() {
        let profiles = [candidate("ethernet", 2)];
        let selected = select(
            &profiles,
            || Ok(vec!["wifi"]),
            |_, target| {
                if target == Some(&"wifi") {
                    Ok("manager")
                } else {
                    Err("default adapter unavailable".into())
                }
            },
            |_| {},
        )
        .unwrap();
        assert_eq!(selected.target, Some("wifi"));
        assert_eq!(selected.manager, "manager");
    }

    #[test]
    fn failed_manager_creation_does_not_hide_another_supported_profile() {
        let profiles = [candidate("broken", 0), candidate("working", 0)];
        let selected = select(
            &profiles,
            || Ok(Vec::<()>::new()),
            |profile, _| {
                if *profile == "working" {
                    Ok(())
                } else {
                    Err("adapter unavailable".into())
                }
            },
            |_| {},
        )
        .unwrap();
        assert_eq!(selected.profile, "working");
    }

    #[test]
    fn policy_and_permission_restrictions_are_not_retried_with_other_adapters() {
        let profiles = [
            candidate("policy", 1),
            candidate("permissions", 7),
            candidate("operator", 3),
        ];
        let result = select::<_, (), ()>(
            &profiles,
            || panic!("must not enumerate adapters for restricted profiles"),
            |_, _| panic!("must not create managers for restricted profiles"),
            |_| {},
        );
        assert!(result.is_err());
    }
}
