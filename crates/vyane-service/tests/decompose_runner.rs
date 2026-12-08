#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Barrier;
use vyane_core::CancellationToken;
use vyane_router::{
    DecompositionLimits, DecompositionPlan, Subtask, build_decomposition_prompt_with_limits,
    build_merge_prompt,
};
use vyane_service::{
    DecomposeError, DecomposePlanSource, DecomposeReport, DecomposeRequest, DecomposeRunner,
    DecomposeStatus, DecomposeStep, DecomposeStepExecutor, DecomposeStepFault, DecomposeStepKind,
    DecomposeTarget, MAX_DECOMPOSE_DEPENDENCY_CONTEXT_BYTES, MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES,
    SubtaskStatus,
};

const SECRET: &str = "sk-decompose-integration-secret-0123456789";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Start(String),
    End(String),
}

/// Offline executor driven by a fixed script. It never touches the network.
#[derive(Default)]
struct Scripted {
    planner_reply: Option<String>,
    failures: BTreeMap<String, DecomposeStepFault>,
    merge_fault: Option<DecomposeStepFault>,
    rendezvous: Option<(BTreeSet<String>, Arc<Barrier>)>,
    delay: Option<Duration>,
    events: Mutex<Vec<Event>>,
    steps: Mutex<Vec<DecomposeStep>>,
    in_flight: AtomicUsize,
    peak_in_flight: AtomicUsize,
}

impl Scripted {
    fn label(step: &DecomposeStep) -> String {
        match step.kind {
            DecomposeStepKind::Subtask => step.subtask.clone().unwrap(),
            other => format!("<{}>", other.as_str()),
        }
    }

    fn events(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }

    fn steps(&self) -> Vec<DecomposeStep> {
        self.steps.lock().unwrap().clone()
    }

    fn subtask_calls(&self) -> Vec<String> {
        self.steps()
            .into_iter()
            .filter(|step| step.kind == DecomposeStepKind::Subtask)
            .map(|step| step.subtask.unwrap())
            .collect()
    }

    fn position(&self, event: &Event) -> usize {
        self.events()
            .iter()
            .position(|candidate| candidate == event)
            .unwrap_or_else(|| panic!("missing {event:?}"))
    }
}

#[async_trait]
impl DecomposeStepExecutor for Scripted {
    async fn execute_step(&self, step: &DecomposeStep) -> Result<String, DecomposeStepFault> {
        let label = Self::label(step);
        self.steps.lock().unwrap().push(step.clone());
        self.events
            .lock()
            .unwrap()
            .push(Event::Start(label.clone()));
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_in_flight.fetch_max(now, Ordering::SeqCst);

        if let Some((names, barrier)) = &self.rendezvous
            && names.contains(&label)
        {
            // Both members of the layer must be in flight at the same time.
            tokio::time::timeout(Duration::from_secs(10), barrier.wait())
                .await
                .expect("same-layer subtasks did not run concurrently");
        }
        if let Some(delay) = self.delay {
            tokio::time::sleep(delay).await;
        }

        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        self.events.lock().unwrap().push(Event::End(label.clone()));
        match step.kind {
            DecomposeStepKind::Plan => self
                .planner_reply
                .clone()
                .ok_or(DecomposeStepFault::Unavailable),
            DecomposeStepKind::Merge => match self.merge_fault {
                Some(fault) => Err(fault),
                None => Ok(format!("merged {} bytes", step.prompt.len())),
            },
            _ => match self.failures.get(&label) {
                Some(fault) => Err(*fault),
                None => Ok(format!("result of {label}")),
            },
        }
    }
}

fn target(selector: &str) -> DecomposeTarget {
    DecomposeTarget::new(selector).unwrap()
}

fn subtask(name: &str, task: &str, depends_on: &[&str]) -> Subtask {
    let mut subtask = Subtask::new(name, task);
    subtask.depends_on = depends_on.iter().map(|&name| name.to_owned()).collect();
    subtask
}

fn plan(subtasks: Vec<Subtask>) -> DecompositionPlan {
    DecompositionPlan {
        should_decompose: subtasks.len() > 1,
        subtasks,
        raw_response: String::new(),
    }
}

/// `root -> left, right -> merge`, listed out of order on purpose.
fn diamond() -> DecompositionPlan {
    plan(vec![
        subtask("merge", "combine both halves", &["right", "left"]),
        subtask("right", "write the right half", &["root"]),
        subtask("root", "survey the problem", &[]),
        subtask("left", "write the left half", &["root"]),
    ])
}

fn diamond_with_rendezvous() -> Scripted {
    Scripted {
        rendezvous: Some((
            BTreeSet::from(["left".to_owned(), "right".to_owned()]),
            Arc::new(Barrier::new(2)),
        )),
        ..Scripted::default()
    }
}

async fn run(
    executor: &Scripted,
    request: DecomposeRequest,
) -> Result<DecomposeReport, DecomposeError> {
    DecomposeRunner::new(executor)
        .run(request, CancellationToken::new())
        .await
}

#[async_trait]
impl DecomposeStepExecutor for &Scripted {
    async fn execute_step(&self, step: &DecomposeStep) -> Result<String, DecomposeStepFault> {
        (**self).execute_step(step).await
    }
}

fn assert_diamond_order(executor: &Scripted) {
    let start = |name: &str| executor.position(&Event::Start(name.to_owned()));
    let end = |name: &str| executor.position(&Event::End(name.to_owned()));
    assert!(end("root") < start("left"));
    assert!(end("root") < start("right"));
    // Same layer: both start before either finishes.
    assert!(start("left") < end("right"));
    assert!(start("right") < end("left"));
    assert!(end("left") < start("merge"));
    assert!(end("right") < start("merge"));
}

#[tokio::test]
async fn diamond_runs_layer_by_layer_and_merges_deterministically() {
    let executor = diamond_with_rendezvous();
    let report = run(
        &executor,
        DecomposeRequest::with_plan("build the widget", diamond(), target("stub/worker"))
            .with_synthesizer(target("stub/synth"))
            .with_dependency_context(true),
    )
    .await
    .unwrap();

    assert_eq!(report.status, DecomposeStatus::Completed);
    assert_eq!(report.plan_source, DecomposePlanSource::Provided);
    assert_eq!(
        report.layers,
        vec![
            vec!["root".to_owned()],
            vec!["left".to_owned(), "right".to_owned()],
            vec!["merge".to_owned()],
        ]
    );
    assert_eq!(report.completed_layers, 3);
    let order: Vec<(&str, usize)> = report
        .subtasks
        .iter()
        .map(|outcome| (outcome.name.as_str(), outcome.layer))
        .collect();
    assert_eq!(
        order,
        vec![("root", 0), ("left", 1), ("right", 1), ("merge", 2)]
    );
    assert!(
        report
            .subtasks
            .iter()
            .all(|outcome| outcome.status == SubtaskStatus::Succeeded
                && outcome.target.as_str() == "stub/worker")
    );
    assert_diamond_order(&executor);

    // With dependency context enabled, the dependent subtask sees its
    // dependencies' results in name order.
    let steps = executor.steps();
    let merge_subtask = steps
        .iter()
        .find(|step| step.subtask.as_deref() == Some("merge"))
        .unwrap();
    assert_eq!(merge_subtask.layer, Some(2));
    let left_at = merge_subtask.prompt.find("result of left").unwrap();
    let right_at = merge_subtask.prompt.find("result of right").unwrap();
    assert!(merge_subtask.prompt.starts_with("combine both halves"));
    assert!(left_at < right_at);

    // The synthesizer step receives exactly build_merge_prompt over the
    // report's deterministic order and runs last.
    let synth = steps.last().unwrap();
    assert_eq!(synth.kind, DecomposeStepKind::Merge);
    assert_eq!(synth.target.as_str(), "stub/synth");
    let expected = build_merge_prompt(
        "build the widget",
        [
            ("root", "result of root"),
            ("left", "result of left"),
            ("right", "result of right"),
            ("merge", "result of merge"),
        ],
    );
    assert_eq!(synth.prompt, expected);
    assert_eq!(
        report.merged_output.as_deref(),
        Some(format!("merged {} bytes", expected.len()).as_str())
    );

    // A second run reports the same thing.
    let again = run(
        &diamond_with_rendezvous(),
        DecomposeRequest::with_plan("build the widget", diamond(), target("stub/worker"))
            .with_synthesizer(target("stub/synth"))
            .with_dependency_context(true),
    )
    .await
    .unwrap();
    assert_eq!(again, report);
}

#[tokio::test]
async fn without_a_synthesizer_the_report_carries_each_result() {
    let executor = diamond_with_rendezvous();
    let report = run(
        &executor,
        DecomposeRequest::with_plan("build the widget", diamond(), target("stub/worker")),
    )
    .await
    .unwrap();
    assert_eq!(report.status, DecomposeStatus::Completed);
    assert!(report.merged_output.is_none());
    assert!(
        executor
            .steps()
            .iter()
            .all(|step| step.kind == DecomposeStepKind::Subtask)
    );
    let outputs: Vec<(&str, &str)> = report.outputs().collect();
    assert_eq!(
        outputs,
        vec![
            ("root", "result of root"),
            ("left", "result of left"),
            ("right", "result of right"),
            ("merge", "result of merge"),
        ]
    );
}

#[tokio::test]
async fn planner_mode_runs_plan_validate_layers_and_merge() {
    let planner_reply = r#"Here is the plan:
```json
{
  "should_decompose": true,
  "subtasks": [
    {"name": "root", "task": "survey the problem", "provider": "auto", "depends_on": []},
    {"name": "left", "task": "write the left half", "provider": "codex", "depends_on": ["root"]},
    {"name": "right", "task": "write the right half", "depends_on": ["root"]},
    {"name": "merge", "task": "combine both halves", "depends_on": ["left", "right"]}
  ]
}
```"#;
    let executor = Scripted {
        planner_reply: Some(planner_reply.to_owned()),
        ..diamond_with_rendezvous()
    };
    let report = run(
        &executor,
        DecomposeRequest::with_planner(
            "build the widget",
            target("stub/planner"),
            target("stub/worker"),
        )
        .with_provider_target("codex", target("stub/coder"))
        .with_synthesizer(target("stub/synth"))
        .with_planner_max_subtasks(6),
    )
    .await
    .unwrap();

    assert_eq!(report.status, DecomposeStatus::Completed);
    assert_eq!(report.plan_source, DecomposePlanSource::Planner);
    assert_eq!(report.completed_layers, 3);
    assert!(report.merged_output.is_some());

    let steps = executor.steps();
    let kinds: Vec<DecomposeStepKind> = steps.iter().map(|step| step.kind).collect();
    assert_eq!(kinds.first(), Some(&DecomposeStepKind::Plan));
    assert_eq!(kinds.last(), Some(&DecomposeStepKind::Merge));
    assert_eq!(
        kinds
            .iter()
            .filter(|kind| **kind == DecomposeStepKind::Subtask)
            .count(),
        4
    );
    let planner = &steps[0];
    assert_eq!(planner.target.as_str(), "stub/planner");
    assert!(planner.prompt.contains("build the widget"));
    assert!(planner.prompt.contains("maximum 6"));
    assert_diamond_order(&executor);

    // A provider hint is only honoured through an explicit mapping.
    let targets: BTreeMap<&str, &str> = report
        .subtasks
        .iter()
        .map(|outcome| (outcome.name.as_str(), outcome.target.as_str()))
        .collect();
    assert_eq!(targets["left"], "stub/coder");
    assert_eq!(targets["right"], "stub/worker");
    assert_eq!(targets["root"], "stub/worker");
}

#[tokio::test]
async fn invalid_plans_fail_closed_before_any_subtask() {
    let cyclic = plan(vec![
        subtask("a", "first", &["b"]),
        subtask("b", "second", &["a"]),
    ]);
    let unknown = plan(vec![
        subtask("a", "first", &[]),
        subtask("b", "second", &["ghost"]),
    ]);
    let chain = plan(vec![
        subtask("a", "first", &[]),
        subtask("b", "second", &["a"]),
        subtask("c", "third", &["b"]),
    ]);
    let cases = [
        (cyclic, DecompositionLimits::default(), "cyclic_dependency"),
        (
            unknown,
            DecompositionLimits::default(),
            "unknown_dependency",
        ),
        (
            chain.clone(),
            DecompositionLimits::default().with_max_subtasks(2),
            "too_many_subtasks",
        ),
        (
            chain,
            DecompositionLimits::default().with_max_layers(2),
            "too_many_layers",
        ),
        (
            plan(Vec::new()),
            DecompositionLimits::default(),
            "empty_plan",
        ),
    ];
    for (bad, limits, code) in cases {
        let executor = Scripted::default();
        let error = run(
            &executor,
            DecomposeRequest::with_plan("build the widget", bad, target("stub/worker"))
                .with_synthesizer(target("stub/synth"))
                .with_limits(limits),
        )
        .await
        .unwrap_err();
        assert_eq!(error, DecomposeError::InvalidPlan { code });
        assert!(executor.steps().is_empty(), "{code} ran a step");
    }

    // A planner reply that is not a plan, or is a cyclic plan, also fails
    // closed after exactly one planner step.
    for reply in [
        "no json here".to_owned(),
        r#"{"should_decompose": true, "subtasks": [
            {"name": "a", "task": "first", "depends_on": ["b"]},
            {"name": "b", "task": "second", "depends_on": ["a"]}]}"#
            .to_owned(),
    ] {
        let executor = Scripted {
            planner_reply: Some(reply),
            ..Scripted::default()
        };
        let error = run(
            &executor,
            DecomposeRequest::with_planner(
                "build the widget",
                target("stub/planner"),
                target("stub/worker"),
            ),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, DecomposeError::InvalidPlan { .. }));
        assert_eq!(executor.steps().len(), 1);
        assert!(executor.subtask_calls().is_empty());
    }

    // A failed planner step is an error, not an empty report.
    let executor = Scripted::default();
    let error = run(
        &executor,
        DecomposeRequest::with_planner(
            "build the widget",
            target("stub/planner"),
            target("stub/worker"),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error,
        DecomposeError::Planner(DecomposeStepFault::Unavailable)
    );
    assert!(executor.subtask_calls().is_empty());
}

#[tokio::test]
async fn a_failed_layer_blocks_every_later_layer() {
    let layered = plan(vec![
        subtask("a", "first a", &[]),
        subtask("b", "first b", &[]),
        subtask("c", "second c", &["a"]),
        subtask("d", "second d", &["b"]),
        subtask("e", "third e", &["c", "d"]),
    ]);
    let executor = Scripted {
        failures: BTreeMap::from([("a".to_owned(), DecomposeStepFault::Unavailable)]),
        ..Scripted::default()
    };
    let report = run(
        &executor,
        DecomposeRequest::with_plan("build the widget", layered, target("stub/worker"))
            .with_synthesizer(target("stub/synth")),
    )
    .await
    .unwrap();

    assert_eq!(report.status, DecomposeStatus::SubtaskFailed);
    assert_eq!(report.completed_layers, 0);
    assert_eq!(report.failed_subtasks().collect::<Vec<_>>(), vec!["a"]);
    // The sibling in the failed layer finished, but nothing after it started.
    assert_eq!(executor.subtask_calls(), vec!["a", "b"]);
    assert!(
        executor
            .steps()
            .iter()
            .all(|step| step.kind == DecomposeStepKind::Subtask)
    );
    let statuses: Vec<(&str, SubtaskStatus)> = report
        .subtasks
        .iter()
        .map(|outcome| (outcome.name.as_str(), outcome.status))
        .collect();
    assert_eq!(
        statuses,
        vec![
            ("a", SubtaskStatus::Failed(DecomposeStepFault::Unavailable)),
            ("b", SubtaskStatus::Succeeded),
            ("c", SubtaskStatus::Skipped),
            ("d", SubtaskStatus::Skipped),
            ("e", SubtaskStatus::Skipped),
        ]
    );
    assert!(report.merged_output.is_none());
    assert!(report.synthesis_fault.is_none());
}

#[tokio::test]
async fn unusable_output_counts_as_a_failure() {
    struct Empty;

    #[async_trait]
    impl DecomposeStepExecutor for Empty {
        async fn execute_step(&self, _step: &DecomposeStep) -> Result<String, DecomposeStepFault> {
            Ok("   ".to_owned())
        }
    }

    let report = DecomposeRunner::new(Empty)
        .run(
            DecomposeRequest::with_plan("build the widget", diamond(), target("stub/worker")),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(report.status, DecomposeStatus::SubtaskFailed);
    assert_eq!(
        report.subtasks[0].status,
        SubtaskStatus::Failed(DecomposeStepFault::UnusableOutput)
    );
    assert!(
        report.subtasks[1..]
            .iter()
            .all(|outcome| outcome.status == SubtaskStatus::Skipped)
    );
}

#[tokio::test]
async fn synthesis_failure_keeps_the_subtask_results() {
    let executor = Scripted {
        merge_fault: Some(DecomposeStepFault::Unavailable),
        ..diamond_with_rendezvous()
    };
    let report = run(
        &executor,
        DecomposeRequest::with_plan("build the widget", diamond(), target("stub/worker"))
            .with_synthesizer(target("stub/synth")),
    )
    .await
    .unwrap();
    assert_eq!(report.status, DecomposeStatus::SynthesisFailed);
    assert_eq!(
        report.synthesis_fault,
        Some(DecomposeStepFault::Unavailable)
    );
    assert_eq!(report.completed_layers, 3);
    assert_eq!(report.outputs().count(), 4);
    assert!(report.merged_output.is_none());
}

#[tokio::test]
async fn in_layer_concurrency_is_bounded() {
    let wide = plan(
        ["a", "b", "c", "d", "e", "f"]
            .iter()
            .map(|name| subtask(name, "independent work", &[]))
            .collect(),
    );
    for limit in [1, 2, 3] {
        let executor = Scripted {
            delay: Some(Duration::from_millis(20)),
            ..Scripted::default()
        };
        let report = run(
            &executor,
            DecomposeRequest::with_plan("build the widget", wide.clone(), target("stub/worker"))
                .with_max_concurrency(limit),
        )
        .await
        .unwrap();
        assert_eq!(report.status, DecomposeStatus::Completed);
        let peak = executor.peak_in_flight.load(Ordering::SeqCst);
        assert!(peak <= limit, "peak {peak} exceeded limit {limit}");
        let names: Vec<&str> = report
            .subtasks
            .iter()
            .map(|outcome| outcome.name.as_str())
            .collect();
        assert_eq!(names, vec!["a", "b", "c", "d", "e", "f"]);
    }
}

#[tokio::test]
async fn cancellation_after_a_layer_skips_the_rest() {
    struct CancelAfterFirst {
        cancel: CancellationToken,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl DecomposeStepExecutor for CancelAfterFirst {
        async fn execute_step(&self, step: &DecomposeStep) -> Result<String, DecomposeStepFault> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.cancel.cancel();
            Ok(format!("done {}", step.subtask.as_deref().unwrap_or("-")))
        }
    }

    let cancel = CancellationToken::new();
    let executor = CancelAfterFirst {
        cancel: cancel.clone(),
        calls: AtomicUsize::new(0),
    };
    let runner = DecomposeRunner::new(executor);
    let report = runner
        .run(
            DecomposeRequest::with_plan("build the widget", diamond(), target("stub/worker"))
                .with_synthesizer(target("stub/synth")),
            cancel,
        )
        .await
        .unwrap();
    assert_eq!(report.status, DecomposeStatus::Cancelled);
    assert_eq!(report.completed_layers, 1);
    assert!(report.merged_output.is_none());
    assert!(
        report.subtasks[1..]
            .iter()
            .all(|outcome| outcome.status == SubtaskStatus::Skipped)
    );
}

#[tokio::test]
async fn errors_and_debug_output_do_not_leak_task_text() {
    let secret_task = format!("deploy using token {SECRET}");

    // Invalid plan whose task bodies carry the secret.
    let cyclic = plan(vec![
        subtask("a", &secret_task, &["b"]),
        subtask("b", &secret_task, &["a"]),
    ]);
    let request = DecomposeRequest::with_plan(&secret_task, cyclic, target("stub/worker"));
    let request_debug = format!("{request:?}");
    assert!(!request_debug.contains(SECRET), "{request_debug}");
    let executor = Scripted::default();
    let error = run(&executor, request).await.unwrap_err();
    for rendered in [error.to_string(), format!("{error:?}")] {
        assert!(!rendered.contains(SECRET), "{rendered}");
    }

    // Planner reply carrying the secret that is not a usable plan.
    let executor = Scripted {
        planner_reply: Some(format!("cannot comply: {SECRET}")),
        ..Scripted::default()
    };
    let request =
        DecomposeRequest::with_planner(&secret_task, target("stub/planner"), target("stub/worker"));
    assert!(!format!("{request:?}").contains(SECRET));
    let error = run(&executor, request).await.unwrap_err();
    for rendered in [error.to_string(), format!("{error:?}")] {
        assert!(!rendered.contains(SECRET), "{rendered}");
    }
    for step in executor.steps() {
        assert!(!format!("{step:?}").contains(SECRET));
    }

    // A completed run whose outputs echo the secret keeps it out of Debug.
    struct Echo;

    #[async_trait]
    impl DecomposeStepExecutor for Echo {
        async fn execute_step(&self, step: &DecomposeStep) -> Result<String, DecomposeStepFault> {
            Ok(format!("echo: {}", step.prompt))
        }
    }

    let report = DecomposeRunner::new(Echo)
        .run(
            DecomposeRequest::with_plan(
                &secret_task,
                plan(vec![
                    subtask("a", &secret_task, &[]),
                    subtask("b", &secret_task, &["a"]),
                ]),
                target("stub/worker"),
            )
            .with_synthesizer(target("stub/synth")),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(report.status, DecomposeStatus::Completed);
    assert!(report.merged_output.as_deref().unwrap().contains(SECRET));
    let report_debug = format!("{report:?}");
    assert!(!report_debug.contains(SECRET), "{report_debug}");
    for outcome in &report.subtasks {
        assert!(!format!("{outcome:?}").contains(SECRET));
    }

    // Failed-subtask reports carry only fault tokens.
    let executor = Scripted {
        failures: BTreeMap::from([("a".to_owned(), DecomposeStepFault::Unavailable)]),
        ..Scripted::default()
    };
    let report = run(
        &executor,
        DecomposeRequest::with_plan(
            &secret_task,
            plan(vec![subtask("a", &secret_task, &[])]),
            target("stub/worker"),
        ),
    )
    .await
    .unwrap();
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains(SECRET), "{encoded}");
    assert!(!format!("{report:?}").contains(SECRET));
}

fn prompt_of<'a>(steps: &'a [DecomposeStep], name: &str) -> &'a str {
    steps
        .iter()
        .find(|step| step.subtask.as_deref() == Some(name))
        .unwrap()
        .prompt
        .as_str()
}

#[tokio::test]
async fn planner_prompt_includes_custom_subtask_and_layer_limits() {
    let task = "build the widget";
    let limits = DecompositionLimits::default()
        .with_max_subtasks(24)
        .with_max_layers(3);
    let executor = Scripted {
        planner_reply: Some(
            r#"{"should_decompose": true, "subtasks": [
                {"name": "root", "task": "survey the problem", "depends_on": []},
                {"name": "next", "task": "finish the work", "depends_on": ["root"]}
            ]}"#
            .to_owned(),
        ),
        ..Scripted::default()
    };
    let report = run(
        &executor,
        DecomposeRequest::with_planner(task, target("stub/planner"), target("stub/worker"))
            .with_limits(limits),
    )
    .await
    .unwrap();
    assert_eq!(report.status, DecomposeStatus::Completed);
    let planner = &executor.steps()[0];
    assert_eq!(planner.kind, DecomposeStepKind::Plan);
    assert_eq!(
        planner.prompt,
        build_decomposition_prompt_with_limits(task, &limits)
    );
    assert!(planner.prompt.contains("maximum 24"));
    assert!(planner.prompt.contains("within 3 execution layers."));

    // An explicit planner cap replaces only max_subtasks. Custom max_layers
    // from the request limits still reach the prompt, and validation is
    // unchanged by this override.
    let mixed = DecompositionLimits::default()
        .with_max_subtasks(24)
        .with_max_layers(5);
    let mut prompted = mixed;
    prompted.max_subtasks = 6;
    let executor = Scripted {
        planner_reply: Some(
            r#"{"should_decompose": true, "subtasks": [
                {"name": "root", "task": "survey the problem", "depends_on": []},
                {"name": "next", "task": "finish the work", "depends_on": ["root"]}
            ]}"#
            .to_owned(),
        ),
        ..Scripted::default()
    };
    run(
        &executor,
        DecomposeRequest::with_planner(task, target("stub/planner"), target("stub/worker"))
            .with_limits(mixed)
            .with_planner_max_subtasks(6),
    )
    .await
    .unwrap();
    assert_eq!(
        executor.steps()[0].prompt,
        build_decomposition_prompt_with_limits(task, &prompted)
    );
    assert!(executor.steps()[0].prompt.contains("maximum 6"));
    assert!(
        executor.steps()[0]
            .prompt
            .contains("within 5 execution layers.")
    );
}

/// `root -> left, right, side -> merge`, with `merge` depending only on the
/// two halves. `side` is an unrelated branch that also consumes `root`.
fn diamond_with_side() -> DecompositionPlan {
    plan(vec![
        subtask("merge", "combine both halves", &["right", "left", "left"]),
        subtask("right", "write the right half", &["root"]),
        subtask("root", "survey the problem", &[]),
        subtask("left", "write the left half", &["root"]),
        subtask("side", "unrelated notes", &["root"]),
    ])
}

#[tokio::test]
async fn dependency_context_feeds_direct_upstream_outputs_in_name_order() {
    let executor = Scripted::default();
    let report = run(
        &executor,
        DecomposeRequest::with_plan(
            "build the widget",
            diamond_with_side(),
            target("stub/worker"),
        )
        .with_dependency_context(true),
    )
    .await
    .unwrap();
    assert_eq!(report.status, DecomposeStatus::Completed);
    assert_eq!(
        report.layers,
        vec![
            vec!["root".to_owned()],
            vec!["left".to_owned(), "right".to_owned(), "side".to_owned()],
            vec!["merge".to_owned()],
        ]
    );

    let steps = executor.steps();
    assert_eq!(prompt_of(&steps, "root"), "survey the problem");

    let left = prompt_of(&steps, "left");
    assert_eq!(
        left,
        "write the left half\n\n## Results from earlier subtasks\n\n### root\nresult of root\n"
    );
    assert!(!left.contains("result of right"));
    assert!(!left.contains("result of side"));

    let right = prompt_of(&steps, "right");
    assert!(right.starts_with("write the right half"));
    assert!(right.contains("result of root"));
    assert!(!right.contains("result of left"));
    assert!(!right.contains("result of side"));

    let merge = prompt_of(&steps, "merge");
    assert_eq!(
        merge,
        "combine both halves\n\n## Results from earlier subtasks\n\n### left\nresult of left\n\n### right\nresult of right\n"
    );
    let left_at = merge.find("result of left").unwrap();
    let right_at = merge.find("result of right").unwrap();
    assert!(left_at < right_at);
    assert_eq!(merge.matches("### left").count(), 1);
    assert!(!merge.contains("result of side"));
    assert!(!merge.contains("result of root"));
    assert!(!merge.contains("unrelated notes"));
}

#[tokio::test]
async fn dependency_context_defaults_to_forwarding_upstream_outputs() {
    let executor = Scripted::default();
    let report = run(
        &executor,
        DecomposeRequest::with_plan(
            "build the widget",
            diamond_with_side(),
            target("stub/worker"),
        ),
    )
    .await
    .unwrap();
    assert_eq!(report.status, DecomposeStatus::Completed);
    let steps = executor.steps();
    assert_eq!(prompt_of(&steps, "root"), "survey the problem");
    assert_eq!(
        prompt_of(&steps, "left"),
        "write the left half\n\n## Results from earlier subtasks\n\n### root\nresult of root\n"
    );
    assert_eq!(
        prompt_of(&steps, "side"),
        "unrelated notes\n\n## Results from earlier subtasks\n\n### root\nresult of root\n"
    );
    let merge = prompt_of(&steps, "merge");
    assert_eq!(
        merge,
        "combine both halves\n\n## Results from earlier subtasks\n\n### left\nresult of left\n\n### right\nresult of right\n"
    );
    assert!(!merge.contains("result of side"));
    assert!(!merge.contains("result of root"));
}

#[tokio::test]
async fn dependency_context_off_keeps_each_subtask_to_its_own_text() {
    let executor = Scripted::default();
    let report = run(
        &executor,
        DecomposeRequest::with_plan(
            "build the widget",
            diamond_with_side(),
            target("stub/worker"),
        )
        .with_dependency_context(false),
    )
    .await
    .unwrap();
    assert_eq!(report.status, DecomposeStatus::Completed);
    let steps = executor.steps();
    let expected = [
        ("root", "survey the problem"),
        ("left", "write the left half"),
        ("right", "write the right half"),
        ("side", "unrelated notes"),
        ("merge", "combine both halves"),
    ];
    for (name, task) in expected {
        assert_eq!(prompt_of(&steps, name), task, "{name}");
    }
    assert!(
        steps
            .iter()
            .all(|step| !step.prompt.contains("Results from earlier subtasks"))
    );
}

#[tokio::test]
async fn dependency_context_truncates_upstream_output_on_char_boundaries() {
    let upstream = "你".repeat(4_000);
    assert!(upstream.len() > MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES);
    assert!(!upstream.is_char_boundary(MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES));

    let steps = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&steps);
    let body = upstream.clone();

    struct LongUpstream {
        body: String,
        steps: Arc<Mutex<Vec<DecomposeStep>>>,
    }

    #[async_trait]
    impl DecomposeStepExecutor for LongUpstream {
        async fn execute_step(&self, step: &DecomposeStep) -> Result<String, DecomposeStepFault> {
            self.steps.lock().unwrap().push(step.clone());
            if step.subtask.as_deref() == Some("root") {
                Ok(self.body.clone())
            } else {
                Ok("done".to_owned())
            }
        }
    }

    let report = DecomposeRunner::new(LongUpstream {
        body,
        steps: recorded,
    })
    .run(
        DecomposeRequest::with_plan(
            "build the widget",
            plan(vec![
                subtask("root", "survey the problem", &[]),
                subtask("child", "use the survey", &["root"]),
            ]),
            target("stub/worker"),
        )
        .with_dependency_context(true),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(report.status, DecomposeStatus::Completed);

    let steps = steps.lock().unwrap();
    let child = prompt_of(&steps, "child");
    assert!(child.starts_with("use the survey"));
    assert!(child.len() - "use the survey".len() <= MAX_DECOMPOSE_DEPENDENCY_CONTEXT_BYTES);
    assert!(child.contains("[truncated]"));
    assert!(!child.contains(&upstream));
    assert!(!child.contains('\u{FFFD}'));

    let header = "\n### root\n";
    let start = child.find(header).unwrap() + header.len();
    let end = child[start..].find("\n[truncated]").unwrap() + start;
    let copied = &child[start..end];
    assert!(copied.len() <= MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES);
    assert_eq!(copied, &upstream[..copied.len()]);
    assert!(upstream.is_char_boundary(copied.len()));
    assert!(copied.len() + "你".len() > MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES);
}

#[tokio::test]
async fn dependency_context_stops_at_the_total_context_budget() {
    let steps = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&steps);
    let names = ["a", "b", "c", "d", "e", "f"];

    struct WideUpstream {
        steps: Arc<Mutex<Vec<DecomposeStep>>>,
    }

    #[async_trait]
    impl DecomposeStepExecutor for WideUpstream {
        async fn execute_step(&self, step: &DecomposeStep) -> Result<String, DecomposeStepFault> {
            self.steps.lock().unwrap().push(step.clone());
            match step.subtask.as_deref() {
                Some("join") => Ok("joined".to_owned()),
                Some(name) => Ok(format!("{name}:{}", "Z".repeat(7_000))),
                None => Ok("unused".to_owned()),
            }
        }
    }

    let report = DecomposeRunner::new(WideUpstream { steps: recorded })
        .run(
            DecomposeRequest::with_plan(
                "build the widget",
                plan(
                    names
                        .into_iter()
                        .map(|name| subtask(name, "produce a part", &[]))
                        .chain(std::iter::once(subtask(
                            "join",
                            "combine the parts",
                            &names,
                        )))
                        .collect(),
                ),
                target("stub/worker"),
            )
            .with_dependency_context(true),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(report.status, DecomposeStatus::Completed);

    let steps = steps.lock().unwrap();
    let join = prompt_of(&steps, "join");
    assert!(join.starts_with("combine the parts"));
    assert!(join.len() - "combine the parts".len() <= MAX_DECOMPOSE_DEPENDENCY_CONTEXT_BYTES);
    assert!(join.contains("\n### a\n"));
    assert!(join.contains("a:"));
    assert!(!join.contains("\n### f\n"));
    assert!(!join.contains("f:"));
    assert!(join.contains("[truncated]"));
    for name in names {
        let own = prompt_of(&steps, name);
        assert_eq!(own, "produce a part", "{name}");
    }
}

#[tokio::test]
async fn dependency_context_omits_a_marker_only_entry_at_the_total_budget() {
    const SECTION_HEADER: &str = "\n\n## Results from earlier subtasks\n";
    const FULL_TRAILER: &str = "\n";
    const TRUNCATED_TRAILER: &str = "\n[truncated]\n";
    let task = "combine the parts";
    let header = |name: &str| format!("\n### {name}\n");
    let max_out = MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES;
    let mut used = SECTION_HEADER.len();
    for name in ["a", "b"] {
        used += header(name).len() + max_out + FULL_TRAILER.len();
    }
    let reserve = header("d").len() + TRUNCATED_TRAILER.len();
    let c_body = MAX_DECOMPOSE_DEPENDENCY_CONTEXT_BYTES
        - used
        - reserve
        - header("c").len()
        - FULL_TRAILER.len();
    assert!(c_body >= 1 && c_body <= max_out);

    let outputs = BTreeMap::from([
        ("a".to_owned(), "A".repeat(max_out)),
        ("b".to_owned(), "B".repeat(max_out)),
        ("c".to_owned(), "C".repeat(c_body)),
        ("d".to_owned(), "D-should-not-appear".to_owned()),
    ]);

    struct SizedUpstream {
        outputs: BTreeMap<String, String>,
        steps: Arc<Mutex<Vec<DecomposeStep>>>,
    }

    #[async_trait]
    impl DecomposeStepExecutor for SizedUpstream {
        async fn execute_step(&self, step: &DecomposeStep) -> Result<String, DecomposeStepFault> {
            self.steps.lock().unwrap().push(step.clone());
            match step.subtask.as_deref() {
                Some("join") => Ok("joined".to_owned()),
                Some(name) => Ok(self.outputs.get(name).cloned().unwrap_or_default()),
                None => Ok("unused".to_owned()),
            }
        }
    }

    let steps = Arc::new(Mutex::new(Vec::new()));
    let report = DecomposeRunner::new(SizedUpstream {
        outputs,
        steps: Arc::clone(&steps),
    })
    .run(
        DecomposeRequest::with_plan(
            "build the widget",
            plan(
                ["a", "b", "c", "d"]
                    .into_iter()
                    .map(|name| subtask(name, "produce a part", &[]))
                    .chain(std::iter::once(subtask(
                        "join",
                        task,
                        &["a", "b", "c", "d"],
                    )))
                    .collect(),
            ),
            target("stub/worker"),
        ),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(report.status, DecomposeStatus::Completed);

    let steps = steps.lock().unwrap();
    let join = prompt_of(&steps, "join");
    assert!(join.starts_with(task));
    assert!(join.contains("\n### a\n") && join.contains(&"A".repeat(max_out)));
    assert!(join.contains("\n### b\n") && join.contains(&"B".repeat(max_out)));
    assert!(join.contains("\n### c\n") && join.contains(&"C".repeat(c_body)));
    assert!(!join.contains("\n### d\n"));
    assert!(!join.contains("D-should-not-appear"));
    assert!(!join.contains("[truncated]"));
    assert_eq!(
        join.len() - task.len() + reserve,
        MAX_DECOMPOSE_DEPENDENCY_CONTEXT_BYTES
    );
}

#[tokio::test]
async fn dependency_context_errors_and_debug_hide_upstream_output() {
    const UPSTREAM: &str = "upstream-output-secret-9f3c2a";

    let request = DecomposeRequest::with_plan(
        format!("deploy using token {UPSTREAM}"),
        plan(vec![
            subtask("root", "survey the problem", &[]),
            subtask("child", "use the survey", &["root"]),
        ]),
        target("stub/worker"),
    )
    .with_dependency_context(true)
    .with_max_concurrency(0);
    let request_debug = format!("{request:?}");
    assert!(!request_debug.contains(UPSTREAM), "{request_debug}");
    let error = run(&Scripted::default(), request).await.unwrap_err();
    for rendered in [error.to_string(), format!("{error:?}")] {
        assert!(!rendered.contains(UPSTREAM), "{rendered}");
    }

    let steps = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&steps);

    struct SensitiveUpstream {
        steps: Arc<Mutex<Vec<DecomposeStep>>>,
    }

    #[async_trait]
    impl DecomposeStepExecutor for SensitiveUpstream {
        async fn execute_step(&self, step: &DecomposeStep) -> Result<String, DecomposeStepFault> {
            self.steps.lock().unwrap().push(step.clone());
            match step.subtask.as_deref() {
                Some("root") => Ok(UPSTREAM.to_owned()),
                Some("child") => Err(DecomposeStepFault::Unavailable),
                _ => Ok("other".to_owned()),
            }
        }
    }

    let report = DecomposeRunner::new(SensitiveUpstream { steps: recorded })
        .run(
            DecomposeRequest::with_plan(
                "build the widget",
                plan(vec![
                    subtask("root", "survey the problem", &[]),
                    subtask("child", "use the survey", &["root"]),
                ]),
                target("stub/worker"),
            )
            .with_dependency_context(true),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(report.status, DecomposeStatus::SubtaskFailed);
    assert_eq!(
        report.subtasks[1].status,
        SubtaskStatus::Failed(DecomposeStepFault::Unavailable)
    );
    let fault = DecomposeStepFault::Unavailable;
    assert!(!fault.to_string().contains(UPSTREAM));
    assert!(!format!("{fault:?}").contains(UPSTREAM));

    let steps = steps.lock().unwrap();
    let child = prompt_of(&steps, "child");
    assert!(child.contains(UPSTREAM), "context was not attached");
    for step in steps.iter() {
        let rendered = format!("{step:?}");
        assert!(!rendered.contains(UPSTREAM), "{rendered}");
    }
    let report_debug = format!("{report:?}");
    assert!(!report_debug.contains(UPSTREAM), "{report_debug}");
    for outcome in &report.subtasks {
        assert!(!format!("{outcome:?}").contains(UPSTREAM));
    }
    assert_eq!(report.subtasks[0].output.as_deref(), Some(UPSTREAM));
}
