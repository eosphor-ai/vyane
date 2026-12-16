use serde::Deserialize;
use serde_json::{Value, json};
use vyane_router::{ComplexitySignals, RoutePreferenceTable, route_task};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    schema_version: u32,
    reference_capture: String,
    task: String,
    tags: Vec<String>,
    explicit_tier: String,
    default_provider: String,
    preferences: RoutePreferenceTable,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    stage: String,
    available_providers: Vec<String>,
    expected_rust: Value,
}

#[test]
fn route_precedence_continues_past_unavailable_preferences() {
    let fixture: Fixture =
        serde_json::from_str(include_str!("fixtures/route-precedence-rust.json"))
            .expect("parse public route precedence fixture");
    assert_eq!(fixture.schema_version, 1);
    assert_eq!(fixture.reference_capture, "not_captured");
    assert!(!fixture.cases.is_empty());

    let mut differences = Vec::new();
    for case in fixture.cases {
        let signals = ComplexitySignals {
            stage: case.stage,
            explicit_tier: Some(fixture.explicit_tier.clone()),
            task_tags: fixture.tags.clone(),
            ..ComplexitySignals::new()
        };
        let selection = route_task(
            &fixture.task,
            &case.available_providers,
            Some(&signals),
            Some(&fixture.preferences),
            &fixture.default_provider,
        );
        let actual = json!({
            "selection_key": selection.selection_key,
            "provider": selection.provider,
            "model": selection.model,
            "effort": selection.effort,
            "tier": selection.tier,
            "tag": selection.tag,
        });
        if actual != case.expected_rust {
            differences.push(format!(
                "{}:\n  expected {}\n  actual   {}",
                case.id, case.expected_rust, actual
            ));
        }
    }

    assert!(differences.is_empty(), "{}", differences.join("\n"));
}
