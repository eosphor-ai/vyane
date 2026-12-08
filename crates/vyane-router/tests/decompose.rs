//! Public behavior of the unwired dependency-wave planner.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::error::Error;

use vyane_router::dag::{self, CycleMode, DagError, UnknownDependencyMode};
use vyane_router::decompose::{self, DECOMPOSE_SYSTEM_PROMPT, DecompositionPlan, Subtask};
use vyane_router::{
    DecompositionLimits, DecompositionValidationError, build_decomposition_prompt,
    build_decomposition_prompt_with_limits, build_merge_prompt, parse_decomposition,
    topological_layers,
};

fn deps(edges: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
    edges
        .iter()
        .map(|(id, dependencies)| {
            (
                (*id).to_string(),
                dependencies.iter().map(|dep| (*dep).to_string()).collect(),
            )
        })
        .collect()
}

fn wave(
    ids: &[&str],
    edges: &[(&str, &[&str])],
    unknown_mode: UnknownDependencyMode,
    cycle_mode: CycleMode,
    sort_layers: bool,
) -> Result<Vec<Vec<String>>, DagError> {
    topological_layers(ids, &deps(edges), unknown_mode, cycle_mode, sort_layers)
}

fn names(layers: &[&[&str]]) -> Vec<Vec<String>> {
    layers
        .iter()
        .map(|layer| layer.iter().map(|id| (*id).to_string()).collect())
        .collect()
}

fn sub(name: &str, task: &str, dependencies: &[&str]) -> Subtask {
    Subtask {
        depends_on: dependencies.iter().map(|dep| (*dep).to_string()).collect(),
        ..Subtask::new(name, task)
    }
}

fn plan(subtasks: Vec<Subtask>) -> DecompositionPlan {
    DecompositionPlan {
        should_decompose: true,
        subtasks,
        raw_response: String::new(),
    }
}

fn wave_names(waves: &[Vec<Subtask>]) -> Vec<Vec<String>> {
    waves
        .iter()
        .map(|wave| wave.iter().map(|subtask| subtask.name.clone()).collect())
        .collect()
}

#[test]
fn unknown_and_cycle_modes() {
    let blocked = &[("ready", &[][..]), ("blocked", &["missing"][..])];
    assert_eq!(
        wave(
            &["ready", "blocked"],
            blocked,
            UnknownDependencyMode::Block,
            CycleMode::Error,
            false,
        ),
        Err(DagError::Cycle {
            remaining: vec!["blocked".to_string()],
        }),
    );
    assert_eq!(
        wave(
            &["b", "a"],
            &[("a", &["missing"][..]), ("b", &["missing"][..])],
            UnknownDependencyMode::Block,
            CycleMode::Error,
            true,
        ),
        Err(DagError::Cycle {
            remaining: vec!["a".to_string(), "b".to_string()],
        }),
    );
    assert_eq!(
        wave(
            &["blocked", "ready"],
            blocked,
            UnknownDependencyMode::Block,
            CycleMode::Remaining,
            false,
        ),
        Ok(names(&[&["ready"], &["blocked"]])),
    );
    assert_eq!(
        wave(
            &["a", "b", "c"],
            &[("b", &["a", "outside"][..]), ("c", &["b"][..]),],
            UnknownDependencyMode::Ignore,
            CycleMode::Error,
            true,
        ),
        Ok(names(&[&["a"], &["b"], &["c"]])),
    );
    assert_eq!(
        wave(
            &["known", "n"],
            &[("n", &["known", "missing"][..])],
            UnknownDependencyMode::Error,
            CycleMode::Remaining,
            false,
        ),
        Err(DagError::UnknownDependency {
            node: "n".to_string(),
            dependency: "missing".to_string(),
        }),
    );
}

#[test]
fn duplicates_self_loops_and_longer_cycles() {
    assert_eq!(
        wave(
            &["a", "b", "a"],
            &[],
            UnknownDependencyMode::Ignore,
            CycleMode::Remaining,
            false,
        ),
        Err(DagError::DuplicateNode("a".to_string())),
    );
    let duplicate = DagError::DuplicateNode("a".to_string());
    assert!(duplicate.to_string().contains("a"));
    let reported: &dyn Error = &duplicate;
    assert_eq!(reported.to_string(), duplicate.to_string());

    assert_eq!(
        wave(
            &["a"],
            &[("a", &["a"][..])],
            UnknownDependencyMode::Error,
            CycleMode::Error,
            true,
        ),
        Err(DagError::Cycle {
            remaining: vec!["a".to_string()],
        }),
    );
    assert_eq!(
        wave(
            &["b", "a"],
            &[("a", &["b"][..]), ("b", &["a"][..])],
            UnknownDependencyMode::Error,
            CycleMode::Error,
            false,
        ),
        Err(DagError::Cycle {
            remaining: vec!["a".to_string(), "b".to_string()],
        }),
    );
    assert_eq!(
        wave(
            &["c", "a", "b"],
            &[("a", &["c"][..]), ("b", &["a"][..]), ("c", &["b"][..]),],
            UnknownDependencyMode::Block,
            CycleMode::Error,
            true,
        ),
        Err(DagError::Cycle {
            remaining: vec!["a".to_string(), "b".to_string(), "c".to_string()],
        }),
    );
    assert_eq!(
        wave(
            &["a", "b"],
            &[("b", &["a", "a"][..])],
            UnknownDependencyMode::Error,
            CycleMode::Error,
            false,
        ),
        Ok(names(&[&["a"], &["b"]])),
    );
}

#[test]
fn empty_pipeline_star_diamond_and_mesh() {
    let empty: BTreeMap<String, Vec<String>> = BTreeMap::new();
    assert_eq!(
        topological_layers(
            Vec::<String>::new(),
            &empty,
            UnknownDependencyMode::Error,
            CycleMode::Error,
            true,
        ),
        Ok(Vec::new()),
    );
    assert_eq!(
        wave(
            &["solo"],
            &[],
            UnknownDependencyMode::Error,
            CycleMode::Error,
            false,
        ),
        Ok(names(&[&["solo"]])),
    );
    assert_eq!(
        wave(
            &["a", "b", "c", "d"],
            &[("b", &["a"][..]), ("c", &["b"][..]), ("d", &["c"][..]),],
            UnknownDependencyMode::Error,
            CycleMode::Error,
            true,
        ),
        Ok(names(&[&["a"], &["b"], &["c"], &["d"]])),
    );

    let star = &[
        ("L3", &["center"][..]),
        ("L1", &["center"][..]),
        ("L2", &["center"][..]),
    ];
    assert_eq!(
        wave(
            &["center", "L3", "L1", "L2"],
            star,
            UnknownDependencyMode::Error,
            CycleMode::Error,
            false,
        ),
        Ok(names(&[&["center"], &["L3", "L1", "L2"]])),
    );
    assert_eq!(
        wave(
            &["center", "L3", "L1", "L2"],
            star,
            UnknownDependencyMode::Error,
            CycleMode::Error,
            true,
        ),
        Ok(names(&[&["center"], &["L1", "L2", "L3"]])),
    );

    assert_eq!(
        wave(
            &["a", "c", "b", "d"],
            &[("c", &["a"][..]), ("b", &["a"][..]), ("d", &["b", "c"][..]),],
            UnknownDependencyMode::Error,
            CycleMode::Error,
            false,
        ),
        Ok(names(&[&["a"], &["c", "b"], &["d"]])),
    );
    assert_eq!(
        wave(
            &["b", "a", "d", "c"],
            &[("c", &["a", "b"][..]), ("d", &["c"][..])],
            UnknownDependencyMode::Ignore,
            CycleMode::Remaining,
            false,
        ),
        Ok(names(&[&["b", "a"], &["c"], &["d"]])),
    );
    assert_eq!(
        wave(
            &["b", "a", "d", "c"],
            &[("c", &["a", "b"][..]), ("d", &["c"][..])],
            UnknownDependencyMode::Ignore,
            CycleMode::Remaining,
            true,
        ),
        Ok(names(&[&["a", "b"], &["c"], &["d"]])),
    );
}

#[test]
fn sort_layers_and_collection_shapes() {
    assert_eq!(
        wave(
            &["b", "a", "c"],
            &[],
            UnknownDependencyMode::Error,
            CycleMode::Error,
            false,
        ),
        Ok(names(&[&["b", "a", "c"]])),
    );
    assert_eq!(
        wave(
            &["b", "a", "c"],
            &[],
            UnknownDependencyMode::Error,
            CycleMode::Error,
            true,
        ),
        Ok(names(&[&["a", "b", "c"]])),
    );
    assert_eq!(
        wave(
            &["b", "a"],
            &[("a", &["b"][..]), ("b", &["a"][..])],
            UnknownDependencyMode::Error,
            CycleMode::Remaining,
            false,
        ),
        Ok(names(&[&["b", "a"]])),
    );
    assert_eq!(
        wave(
            &["b", "a"],
            &[("a", &["b"][..]), ("b", &["a"][..])],
            UnknownDependencyMode::Error,
            CycleMode::Remaining,
            true,
        ),
        Ok(names(&[&["a", "b"]])),
    );

    let ids = ["a".to_string(), "b".to_string()];
    let mut owned: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    owned.insert("b".to_string(), vec!["a"]);
    assert_eq!(
        dag::topological_layers(
            ids.iter(),
            &owned,
            UnknownDependencyMode::Error,
            CycleMode::Error,
            false,
        ),
        Ok(names(&[&["a"], &["b"]])),
    );

    let slice: &[&str] = &["b", "a"];
    let none: &[&str] = &[];
    let repeated: &[&str] = &["a", "a"];
    let mut borrowed: BTreeMap<String, &[&str]> = BTreeMap::new();
    borrowed.insert("a".to_string(), none);
    borrowed.insert("b".to_string(), repeated);
    assert_eq!(
        topological_layers(
            slice,
            &borrowed,
            UnknownDependencyMode::Block,
            CycleMode::Error,
            true,
        ),
        Ok(names(&[&["a"], &["b"]])),
    );
}

#[test]
fn parse_decomposition_accepts_objects_fences_and_prose() {
    let plain = "  {\"should_decompose\": false, \"subtasks\": [{\"name\": \"single\", \"task\": \"Do the thing\"}]}  ";
    let plan = parse_decomposition(plain);
    assert!(!plan.should_decompose);
    assert_eq!(plan.subtasks[0].provider, "auto");
    assert!(plan.subtasks[0].depends_on.is_empty());
    assert_eq!(plan.raw_response, plain);

    let multi = serde_json::json!({
        "should_decompose": true,
        "subtasks": [
            {"name": "a", "task": "Task A"},
            {"name": "b", "task": "Task B", "provider": "codex", "depends_on": ["a"]}
        ]
    });
    let multi = multi.to_string();
    let parsed = parse_decomposition(&multi);
    assert!(parsed.should_decompose);
    assert_eq!(parsed.subtasks[0].provider, "auto");
    assert_eq!(parsed.subtasks[1].depends_on, vec!["a".to_string()]);
    assert_eq!(parsed.raw_response, multi);

    let fenced = format!("prose before\n```json\n{multi}\n```\nafter");
    assert!(parse_decomposition(&fenced).should_decompose);
    let bare = format!("```\r\n{multi}\r\n```");
    assert_eq!(parse_decomposition(&bare).subtasks.len(), 2);
    let one_line = format!("```json {multi} ```");
    assert!(parse_decomposition(&one_line).should_decompose);

    let flat = "前文 {\"should_decompose\": false, \"note\": \"keep\"} 后文";
    let flat_plan = parse_decomposition(flat);
    assert!(!flat_plan.should_decompose);
    assert!(flat_plan.subtasks.is_empty());
    assert_eq!(flat_plan.raw_response, flat);

    let nested = format!("\u{feff}😀分解 {multi} 完成");
    let nested_plan = parse_decomposition(&nested);
    assert!(nested_plan.should_decompose);
    assert_eq!(nested_plan.subtasks[0].name, "a");
    assert_eq!(nested_plan.raw_response, nested);

    let restored: Subtask = serde_json::from_str(r#"{"name":"a","task":"t"}"#).unwrap();
    assert_eq!(restored, Subtask::new("a", "t"));
    let restored_plan: DecompositionPlan =
        serde_json::from_str(r#"{"should_decompose":false,"subtasks":[]}"#).unwrap();
    assert_eq!(restored_plan.raw_response, "");
}

#[test]
fn parse_decomposition_drops_bad_input() {
    for response in [
        "",
        "   ",
        "This is not JSON at all",
        "{not json",
        "[]",
        "\"str\"",
        "\u{feff}你好",
        "😀{oops",
        r#"{"should_decompose": true, "subtasks": {"name": "a", "task": "A"}}"#,
    ] {
        let plan = parse_decomposition(response);
        assert!(!plan.should_decompose, "{response:?}");
        assert!(plan.subtasks.is_empty(), "{response:?}");
        assert_eq!(plan.raw_response, response);
    }

    let mixed = r#"{"should_decompose": true, "subtasks": [null, {"name": "", "task": "x"}, {"name": "good", "task": ""}, {"task": "missing name"}, {"name": "no_task"}, {"name": "kept", "task": "Valid", "provider": "codex"}, {"name": " ", "task": "spaced"}]}"#;
    let plan = parse_decomposition(mixed);
    assert_eq!(
        plan.subtasks
            .iter()
            .map(|subtask| subtask.name.as_str())
            .collect::<Vec<_>>(),
        vec!["kept", " "],
    );
    assert!(plan.should_decompose);
    assert_eq!(plan.raw_response, mixed);

    let only_one =
        r#"{"should_decompose": true, "subtasks": [{"name": "only_one", "task": "Simple task"}]}"#;
    assert!(!parse_decomposition(only_one).should_decompose);

    let bad_fence = "```json\n{ not valid }\n```\n{\"should_decompose\": true, \"subtasks\": [{\"name\": \"a\", \"task\": \"A\"}, {\"name\": \"b\", \"task\": \"B\"}]}";
    let plan = parse_decomposition(bad_fence);
    assert!(!plan.should_decompose);
    assert!(plan.subtasks.is_empty());
    assert_eq!(plan.raw_response, bad_fence);
}

#[test]
fn execution_order_waves() {
    let empty = DecompositionPlan {
        should_decompose: false,
        subtasks: Vec::new(),
        raw_response: String::new(),
    };
    assert!(empty.is_parallel());
    assert!(empty.execution_order().is_empty());

    let parallel = plan(vec![
        sub("a", "A", &[]),
        sub("b", "B", &[]),
        sub("c", "C", &[]),
    ]);
    assert!(parallel.is_parallel());
    assert_eq!(parallel.execution_order().len(), 1);
    assert_eq!(parallel.execution_order()[0].len(), 3);

    let sequential = plan(vec![
        sub("a", "A", &[]),
        sub("b", "B", &["a"]),
        sub("c", "C", &["b"]),
    ]);
    assert!(!sequential.is_parallel());
    assert_eq!(
        wave_names(&sequential.execution_order()),
        vec![vec!["a"], vec!["b"], vec!["c"]],
    );

    let mixed = plan(vec![
        sub("impl_be", "Backend", &[]),
        sub("impl_fe", "Frontend", &[]),
        sub("review", "Review", &["impl_be", "impl_fe"]),
    ]);
    let waves = mixed.execution_order();
    assert_eq!(waves.len(), 2);
    assert_eq!(waves[0].len(), 2);
    assert_eq!(waves[1][0].name, "review");

    let diamond = plan(vec![
        sub("a", "A", &[]),
        sub("c", "C", &["a"]),
        sub("b", "B", &["a"]),
        sub("d", "D", &["b", "c"]),
    ]);
    assert_eq!(
        wave_names(&diamond.execution_order()),
        vec![vec!["a"], vec!["c", "b"], vec!["d"]],
    );

    let mesh = plan(vec![
        sub("b", "B", &[]),
        sub("a", "A", &[]),
        sub("c", "C", &["a", "b"]),
        sub("d", "D", &["c"]),
    ]);
    assert_eq!(
        wave_names(&mesh.execution_order()),
        vec![vec!["b", "a"], vec!["c"], vec!["d"]],
    );

    let cycle = plan(vec![sub("a", "A", &["b"]), sub("b", "B", &["a"])]);
    assert_eq!(wave_names(&cycle.execution_order()), vec![vec!["a", "b"]]);

    let blocked = plan(vec![
        sub("ready", "Ready", &[]),
        sub("blocked", "Blocked", &["missing"]),
    ]);
    assert_eq!(
        wave_names(&blocked.execution_order()),
        vec![vec!["ready"], vec!["blocked"]],
    );

    let repeated = plan(vec![sub("a", "A", &[]), sub("b", "B", &["a", "a"])]);
    assert_eq!(
        wave_names(&repeated.execution_order()),
        vec![vec!["a"], vec!["b"]],
    );

    let first = sub("same", "First task", &[]);
    let second = sub("same", "Second task", &[]);
    let duplicates = plan(vec![first.clone(), second.clone()]);
    assert_eq!(duplicates.execution_order(), vec![vec![first, second]]);

    let named = plan(vec![
        sub("same", "First", &[]),
        sub("same", "Second", &["same"]),
    ]);
    assert_eq!(
        named
            .execution_order()
            .iter()
            .map(|wave| wave[0].task.clone())
            .collect::<Vec<_>>(),
        vec!["First".to_string(), "Second".to_string()],
    );

    let forced = plan(vec![
        sub("same", "First", &["other"]),
        sub("other", "Other", &["same"]),
    ]);
    assert_eq!(forced.execution_order().len(), 1);
    assert_eq!(forced.execution_order()[0].len(), 2);
}

#[test]
fn merge_prompt_matches_section_join() {
    let expected = "The following task was decomposed into subtasks and each was handled by a specialized AI model. Synthesize the results into a single, cohesive response.\n\n## Original Task\nBuild a web app\n\n## Subtask Results\n\n### backend\nREST API code here\n\n### frontend\nReact components here\n\n\n## Instructions\nCombine the above results into a unified response. Resolve any contradictions, remove redundancy, and ensure completeness.";
    assert_eq!(expected.len(), 415);

    let mut map = BTreeMap::new();
    map.insert("frontend".to_string(), "React components here".to_string());
    map.insert("backend".to_string(), "REST API code here".to_string());
    assert_eq!(build_merge_prompt("Build a web app", &map), expected);
    assert_eq!(build_merge_prompt("Build a web app", map), expected);

    let ordered = vec![
        ("zeta".to_string(), "last".to_string()),
        ("alpha".to_string(), "first".to_string()),
    ];
    let prompt = build_merge_prompt("T", ordered);
    let zeta = prompt.find("### zeta").unwrap();
    let alpha = prompt.find("### alpha").unwrap();
    assert!(zeta < alpha);

    let empty = decompose::build_merge_prompt("T", Vec::<(&str, &str)>::new());
    assert_eq!(empty.len(), 333);
    assert!(empty.contains("## Subtask Results\n\n\n## Instructions\n"));
    assert!(DECOMPOSE_SYSTEM_PROMPT.contains("\"should_decompose\": true/false"));
    assert!(DECOMPOSE_SYSTEM_PROMPT.contains("\u{2014}"));
    assert_eq!(DECOMPOSE_SYSTEM_PROMPT.len(), 1010);
    assert_eq!(DECOMPOSE_SYSTEM_PROMPT.chars().count(), 1008);
}

#[test]
fn public_validation_and_prompt_contract_from_external_crate() {
    let prompt = build_decomposition_prompt("Ship feature end to end", 0);
    assert_eq!(
        prompt,
        build_decomposition_prompt("Ship feature end to end", 1)
    );
    assert_eq!(
        build_decomposition_prompt("Ship feature end to end", 99),
        build_decomposition_prompt(
            "Ship feature end to end",
            DecompositionLimits::DEFAULT_MAX_SUBTASKS
        ),
    );

    let raw = r#"```json
    {
      "should_decompose": true,
      "subtasks": [
        {"name": "A", "task": "Root step", "provider": "claude", "depends_on": []},
        {"name": "B", "task": "Left branch", "provider": "codex", "depends_on": ["A"]},
        {"name": "C", "task": "Right branch", "provider": "gemini", "depends_on": ["A"]},
        {"name": "D", "task": "Final verification", "provider": "auto", "depends_on": ["B", "C"]}
      ]
    }
    ```"#;
    let parsed = parse_decomposition(raw);
    assert!(parsed.should_decompose);
    let layers = parsed.validate().unwrap();
    assert_eq!(
        wave_names(&layers),
        vec![vec!["A"], vec!["B", "C"], vec!["D"]]
    );

    let mut strict_limits = DecompositionLimits::default().with_max_layers(2);
    strict_limits.max_subtasks = 4;
    let err = parsed.validate_with_limits(&strict_limits).unwrap_err();
    match err {
        DecompositionValidationError::TooManyLayers { count: 3, max: 2 } => {}
        other => panic!("unexpected error: {other:?}"),
    }

    let partial_limits: DecompositionLimits =
        serde_json::from_str(r#"{"max_subtasks": 5, "max_layers": 2}"#).unwrap();
    assert_eq!(partial_limits.max_subtasks, 5);
    assert_eq!(partial_limits.max_layers, 2);
    assert_eq!(
        partial_limits.max_name_bytes,
        DecompositionLimits::DEFAULT_MAX_NAME_BYTES
    );

    let custom_prompt =
        build_decomposition_prompt_with_limits("Ship feature end to end", &partial_limits);
    assert!(custom_prompt.contains("Return between 1 and 5 subtasks (maximum 5)."));
    assert!(custom_prompt.contains("within 2 execution layers."));

    let bidi_plan = plan(vec![sub("safe\u{202e}spoof", "Run check", &[])]);
    assert_eq!(
        bidi_plan.validate(),
        Err(DecompositionValidationError::SubtaskNameControlChar { index: 0 }),
    );
}

mod property_tests {
    use std::collections::{BTreeMap, BTreeSet, HashMap};

    use proptest::prelude::*;
    use vyane_router::dag::{CycleMode, DagError, UnknownDependencyMode, topological_layers};
    use vyane_router::decompose::{
        DecompositionLimits, DecompositionPlan, DecompositionValidationError, Subtask,
    };

    /// Generate a random DAG over `n` nodes by only allowing edges from a later
    /// topological index to an earlier one, then shuffling input order.
    fn arb_acyclic_graph(
        max_nodes: usize,
    ) -> impl Strategy<Value = (Vec<String>, BTreeMap<String, Vec<String>>)> {
        (0..=max_nodes).prop_flat_map(|n| {
            let names: Vec<String> = (0..n).map(|i| format!("n{i:02}")).collect();
            let edge_count = n.saturating_mul(n.saturating_sub(1)) / 2;
            (
                Just(names.clone()),
                proptest::collection::vec(any::<bool>(), edge_count),
                Just(names).prop_shuffle(),
            )
                .prop_map(|(canonical, bits, shuffled)| {
                    let mut deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
                    let mut cursor = 0usize;
                    for i in 0..canonical.len() {
                        let mut node_deps = Vec::new();
                        for dep in canonical.iter().take(i) {
                            if bits[cursor] {
                                node_deps.push(dep.clone());
                            }
                            cursor += 1;
                        }
                        deps.insert(canonical[i].clone(), node_deps);
                    }
                    (shuffled, deps)
                })
        })
    }

    proptest! {
        #[test]
        fn prop_dag_layers_partition_respect_dependencies_and_have_minimal_depth(
            (ids, deps) in arb_acyclic_graph(12),
            sort_layers in any::<bool>(),
        ) {
            let layers = topological_layers(
                &ids,
                &deps,
                UnknownDependencyMode::Error,
                CycleMode::Error,
                sort_layers,
            )
            .expect("acyclic graph must produce layers");

            // Every layer is non-empty and covers each input node exactly once.
            let mut layer_of: HashMap<&str, usize> = HashMap::new();
            for (layer_idx, layer) in layers.iter().enumerate() {
                prop_assert!(!layer.is_empty());
                if sort_layers {
                    let mut sorted = layer.clone();
                    sorted.sort();
                    prop_assert_eq!(layer, &sorted);
                }
                for node in layer {
                    prop_assert!(
                        layer_of.insert(node.as_str(), layer_idx).is_none(),
                        "node appeared twice: {node}"
                    );
                }
            }
            prop_assert_eq!(layer_of.len(), ids.len());
            for id in &ids {
                prop_assert!(layer_of.contains_key(id.as_str()));
            }

            // Every dependency lies strictly before its dependent, and every node
            // in layer k > 0 has at least one dependency in layer k - 1.
            for (node, node_deps) in &deps {
                let node_layer = layer_of[node.as_str()];
                let mut max_dep_layer: Option<usize> = None;
                for dep in node_deps {
                    let dep_layer = layer_of[dep.as_str()];
                    prop_assert!(dep_layer < node_layer);
                    max_dep_layer = Some(max_dep_layer.map_or(dep_layer, |cur| cur.max(dep_layer)));
                }
                if node_layer == 0 {
                    prop_assert!(node_deps.is_empty());
                } else {
                    prop_assert_eq!(max_dep_layer, Some(node_layer - 1));
                }
            }
        }

        #[test]
        fn prop_dag_cycle_always_errors_with_sorted_remaining_or_falls_back(
            cycle_len in 1usize..=8,
            tail_len in 0usize..=4,
            sort_layers in any::<bool>(),
        ) {
            let mut ids: Vec<String> = (0..tail_len).map(|i| format!("pre{i}")).collect();
            let cycle_nodes: Vec<String> = (0..cycle_len).map(|i| format!("cyc{i}")).collect();
            ids.extend(cycle_nodes.iter().cloned());

            let mut deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for i in 0..cycle_len {
                let prev = &cycle_nodes[(i + cycle_len - 1) % cycle_len];
                deps.insert(cycle_nodes[i].clone(), vec![prev.clone()]);
            }

            let err = topological_layers(
                &ids,
                &deps,
                UnknownDependencyMode::Error,
                CycleMode::Error,
                sort_layers,
            )
            .expect_err("graph with cycle must fail under CycleMode::Error");
            match err {
                DagError::Cycle { remaining } => {
                    let mut expected = cycle_nodes.clone();
                    expected.sort();
                    prop_assert_eq!(remaining, expected);
                }
                other => prop_assert!(false, "expected Cycle, got {other:?}"),
            }

            let fallback = topological_layers(
                &ids,
                &deps,
                UnknownDependencyMode::Error,
                CycleMode::Remaining,
                sort_layers,
            )
            .expect("CycleMode::Remaining must always succeed");
            let seen: BTreeSet<String> = fallback.into_iter().flatten().collect();
            let expected_all: BTreeSet<String> = ids.into_iter().collect();
            prop_assert_eq!(seen, expected_all);
        }

        #[test]
        fn prop_decomposition_limits_enforce_subtask_and_layer_ceilings(
            n in 1usize..=10,
            max_subtasks in 1usize..=10,
            max_layers in 1usize..=10,
        ) {
            // Build a linear chain of length `n`, which has exactly `n` layers.
            let subtasks: Vec<Subtask> = (0..n)
                .map(|i| {
                    let mut st = Subtask::new(format!("step_{i}"), format!("Execute step {i}"));
                    if i > 0 {
                        st.depends_on.push(format!("step_{}", i - 1));
                    }
                    st
                })
                .collect();
            let plan = DecompositionPlan {
                should_decompose: n > 1,
                subtasks,
                raw_response: String::new(),
            };
            let limits = DecompositionLimits::new()
                .with_max_subtasks(max_subtasks)
                .with_max_layers(max_layers);

            let result = plan.validate_with_limits(&limits);
            if n > max_subtasks {
                prop_assert_eq!(
                    result,
                    Err(DecompositionValidationError::TooManySubtasks {
                        count: n,
                        max: max_subtasks,
                    })
                );
            } else if n > max_layers {
                prop_assert_eq!(
                    result,
                    Err(DecompositionValidationError::TooManyLayers {
                        count: n,
                        max: max_layers,
                    })
                );
            } else {
                let layers = result.expect("chain within subtask and layer ceilings must validate");
                prop_assert_eq!(layers.len(), n);
            }
        }

        #[test]
        fn prop_decomposition_limits_enforce_byte_and_dependency_bounds_without_echoing_task(
            max_name_bytes in 4usize..=24,
            max_task_bytes in 8usize..=48,
            extra_bytes in 1usize..=16,
            max_deps in 0usize..=6,
        ) {
            let limits = DecompositionLimits::new()
                .with_max_name_bytes(max_name_bytes)
                .with_max_task_bytes(max_task_bytes)
                .with_max_dependencies_per_subtask(max_deps);

            // Oversized name is rejected with SubtaskNameTooLong.
            let long_name = "a".repeat(max_name_bytes + extra_bytes);
            let name_plan = DecompositionPlan {
                should_decompose: false,
                subtasks: vec![Subtask::new(long_name.clone(), "ok")],
                raw_response: String::new(),
            };
            let name_err = name_plan.validate_with_limits(&limits).unwrap_err();
            prop_assert_eq!(
                name_err,
                DecompositionValidationError::SubtaskNameTooLong {
                    index: 0,
                    bytes: long_name.len(),
                    max: max_name_bytes,
                }
            );

            // Oversized task is rejected and its Display message never echoes the raw task body.
            let canary = format!("SECRET_BODY_{}", "x".repeat(max_task_bytes + extra_bytes));
            let task_plan = DecompositionPlan {
                should_decompose: false,
                subtasks: vec![Subtask::new("ok", canary.clone())],
                raw_response: String::new(),
            };
            let task_err = task_plan.validate_with_limits(&limits).unwrap_err();
            let rendered = task_err.to_string();
            prop_assert!(!rendered.contains(&canary));
            prop_assert_eq!(
                task_err,
                DecompositionValidationError::SubtaskTaskTooLong {
                    subtask: "ok".to_string(),
                    bytes: canary.len(),
                    max: max_task_bytes,
                }
            );

            // Exceeding max_dependencies_per_subtask is rejected.
            let dep_count = max_deps + 1;
            let mut subtasks: Vec<Subtask> = (0..dep_count)
                .map(|i| Subtask::new(format!("d{i}"), "leaf"))
                .collect();
            let mut sink = Subtask::new("sink", "join");
            sink.depends_on = (0..dep_count).map(|i| format!("d{i}")).collect();
            subtasks.push(sink);
            let dep_plan = DecompositionPlan {
                should_decompose: true,
                subtasks,
                raw_response: String::new(),
            };
            let dep_err = dep_plan.validate_with_limits(&limits).unwrap_err();
            prop_assert_eq!(
                dep_err,
                DecompositionValidationError::TooManyDependencies {
                    subtask: "sink".to_string(),
                    count: dep_count,
                    max: max_deps,
                }
            );
        }
    }
}
