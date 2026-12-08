//! Parse, validate, and order a decomposition plan.
//!
//! [`build_decomposition_prompt`] and [`build_decomposition_prompt_with_limits`]
//! format deterministic planner prompts whose JSON output matches
//! [`parse_decomposition`]. [`parse_decomposition`] reads
//! one JSON object from a bare document, a markdown fence, or prose that
//! contains an object with `should_decompose`.
//! [`DecompositionPlan::validate`] and [`DecompositionPlan::validate_with_limits`]
//! enforce strict bounds and fail-closed DAG layering, while
//! [`DecompositionPlan::execution_order`] provides lenient wave grouping.
//! [`build_merge_prompt`] asks a later model to combine subtask results.
//!
//! This module does not call a model. [`crate::route_task`], the CLI, and the
//! daemon do not call it. `vyane-workflow` can compile a checked
//! [`DecompositionPlan`] into a workflow plan.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use serde::Deserialize;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::dag::{CycleMode, DagError, UnknownDependencyMode, topological_layers};

/// Instructions for a planner that may split one task into subtasks.
pub const DECOMPOSE_SYSTEM_PROMPT: &str = r#"You are a task decomposition planner for a multi-model AI system.
Analyze the given task and decide whether to decompose it into subtasks.

Available providers and their strengths:
- codex: code generation, algorithms, debugging, refactoring
- gemini: research, design, documentation, multimodal
- claude: architecture, reasoning, analysis, review
- aliyun: code review, alternative perspective (Chinese models)
- ollama: local models, privacy-sensitive tasks

Rules:
1. Only decompose if the task has 2+ genuinely distinct concerns
2. If the task is simple or focused, return a single subtask
3. Maximize parallelism — minimize dependencies between subtasks
4. Each subtask should be self-contained enough for one model to handle

Return ONLY a JSON object with this schema:
{
  "should_decompose": true/false,
  "subtasks": [
    {
      "name": "short_identifier",
      "task": "full subtask description with all needed context",
      "provider": "best_provider_name",
      "depends_on": []
    }
  ]
}"#;

fn default_provider() -> String {
    "auto".to_string()
}

/// One piece of a decomposition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subtask {
    /// Short id used by `depends_on`.
    pub name: String,
    /// Full instructions for the model that runs this piece.
    pub task: String,
    /// Provider id. Omitted JSON uses `auto`.
    #[serde(default = "default_provider")]
    pub provider: String,
    /// Names that must finish before this subtask. Omitted JSON is empty.
    #[serde(default)]
    pub depends_on: Vec<String>,
}

impl Subtask {
    /// A subtask whose provider is `auto` and whose dependency list is empty.
    pub fn new(name: impl Into<String>, task: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            task: task.into(),
            provider: default_provider(),
            depends_on: Vec::new(),
        }
    }
}

/// Bounds enforced when validating a [`DecompositionPlan`].
///
/// Omitted fields fall back to [`DecompositionLimits::default`] when
/// deserializing from partial JSON or other serde inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct DecompositionLimits {
    /// Maximum number of subtasks allowed in a single plan.
    pub max_subtasks: usize,
    /// Maximum number of dependency execution layers allowed.
    pub max_layers: usize,
    /// Maximum UTF-8 byte length of a subtask `name`.
    pub max_name_bytes: usize,
    /// Maximum UTF-8 byte length of a subtask `task` description.
    pub max_task_bytes: usize,
    /// Maximum number of entries allowed in a single subtask's `depends_on`.
    pub max_dependencies_per_subtask: usize,
}

impl DecompositionLimits {
    /// Default ceiling for [`Self::max_subtasks`].
    pub const DEFAULT_MAX_SUBTASKS: usize = 16;
    /// Default ceiling for [`Self::max_layers`].
    pub const DEFAULT_MAX_LAYERS: usize = 8;
    /// Default ceiling for [`Self::max_name_bytes`].
    pub const DEFAULT_MAX_NAME_BYTES: usize = 128;
    /// Default ceiling for [`Self::max_task_bytes`].
    pub const DEFAULT_MAX_TASK_BYTES: usize = 16_384;
    /// Default ceiling for [`Self::max_dependencies_per_subtask`].
    pub const DEFAULT_MAX_DEPENDENCIES_PER_SUBTASK: usize = 16;

    /// Return the default validation limits.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_subtasks: Self::DEFAULT_MAX_SUBTASKS,
            max_layers: Self::DEFAULT_MAX_LAYERS,
            max_name_bytes: Self::DEFAULT_MAX_NAME_BYTES,
            max_task_bytes: Self::DEFAULT_MAX_TASK_BYTES,
            max_dependencies_per_subtask: Self::DEFAULT_MAX_DEPENDENCIES_PER_SUBTASK,
        }
    }

    /// Return a copy with [`Self::max_subtasks`] updated.
    #[must_use]
    pub const fn with_max_subtasks(mut self, max_subtasks: usize) -> Self {
        self.max_subtasks = max_subtasks;
        self
    }

    /// Return a copy with [`Self::max_layers`] updated.
    #[must_use]
    pub const fn with_max_layers(mut self, max_layers: usize) -> Self {
        self.max_layers = max_layers;
        self
    }

    /// Return a copy with [`Self::max_name_bytes`] updated.
    #[must_use]
    pub const fn with_max_name_bytes(mut self, max_name_bytes: usize) -> Self {
        self.max_name_bytes = max_name_bytes;
        self
    }

    /// Return a copy with [`Self::max_task_bytes`] updated.
    #[must_use]
    pub const fn with_max_task_bytes(mut self, max_task_bytes: usize) -> Self {
        self.max_task_bytes = max_task_bytes;
        self
    }

    /// Return a copy with [`Self::max_dependencies_per_subtask`] updated.
    #[must_use]
    pub const fn with_max_dependencies_per_subtask(
        mut self,
        max_dependencies_per_subtask: usize,
    ) -> Self {
        self.max_dependencies_per_subtask = max_dependencies_per_subtask;
        self
    }
}

impl Default for DecompositionLimits {
    fn default() -> Self {
        Self::new()
    }
}

/// Strict validation failure for a [`DecompositionPlan`].
///
/// Formatted messages never echo raw subtask instruction text or unvalidated
/// oversized / control-character identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecompositionValidationError {
    /// The plan contains zero subtasks.
    EmptyPlan,
    /// The plan exceeds [`DecompositionLimits::max_subtasks`].
    TooManySubtasks {
        /// Actual number of subtasks in the plan.
        count: usize,
        /// Configured maximum.
        max: usize,
    },
    /// The dependency DAG requires more layers than [`DecompositionLimits::max_layers`].
    TooManyLayers {
        /// Actual number of execution layers.
        count: usize,
        /// Configured maximum.
        max: usize,
    },
    /// A subtask name is empty or whitespace-only.
    EmptySubtaskName {
        /// Zero-based index of the offending subtask.
        index: usize,
    },
    /// A subtask name exceeds [`DecompositionLimits::max_name_bytes`].
    SubtaskNameTooLong {
        /// Zero-based index of the offending subtask.
        index: usize,
        /// UTF-8 byte length of the subtask name.
        bytes: usize,
        /// Configured maximum byte length.
        max: usize,
    },
    /// A subtask name contains an ASCII/Unicode control or invisible/bidi format character.
    SubtaskNameControlChar {
        /// Zero-based index of the offending subtask.
        index: usize,
    },
    /// Two or more subtasks share the same name.
    DuplicateSubtaskName {
        /// The repeated validated subtask name.
        name: String,
    },
    /// A subtask's task body is empty or whitespace-only.
    EmptySubtaskTask {
        /// Validated name of the offending subtask.
        subtask: String,
    },
    /// A subtask's task body exceeds [`DecompositionLimits::max_task_bytes`].
    SubtaskTaskTooLong {
        /// Validated name of the offending subtask.
        subtask: String,
        /// UTF-8 byte length of the task body.
        bytes: usize,
        /// Configured maximum byte length.
        max: usize,
    },
    /// A subtask lists its own name in `depends_on`.
    SelfDependency {
        /// Validated name of the offending subtask.
        subtask: String,
    },
    /// A subtask declares more dependencies than [`DecompositionLimits::max_dependencies_per_subtask`].
    TooManyDependencies {
        /// Validated name of the offending subtask.
        subtask: String,
        /// Actual number of dependencies declared on this subtask.
        count: usize,
        /// Configured maximum per subtask.
        max: usize,
    },
    /// A subtask depends on an identifier that does not match any subtask in the plan.
    UnknownDependency {
        /// Validated name of the subtask declaring the dependency.
        subtask: String,
        /// Missing dependency identifier.
        dependency: String,
    },
    /// Subtask dependencies form a cycle and cannot be ordered into execution layers.
    CyclicDependency {
        /// Sorted identifiers of subtasks blocked by the cycle.
        remaining: Vec<String>,
    },
}

impl DecompositionValidationError {
    /// Stable `snake_case` category token without dynamic identifiers or counts.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::EmptyPlan => "empty_plan",
            Self::TooManySubtasks { .. } => "too_many_subtasks",
            Self::TooManyLayers { .. } => "too_many_layers",
            Self::EmptySubtaskName { .. } => "empty_subtask_name",
            Self::SubtaskNameTooLong { .. } => "subtask_name_too_long",
            Self::SubtaskNameControlChar { .. } => "subtask_name_control_char",
            Self::DuplicateSubtaskName { .. } => "duplicate_subtask_name",
            Self::EmptySubtaskTask { .. } => "empty_subtask_task",
            Self::SubtaskTaskTooLong { .. } => "subtask_task_too_long",
            Self::SelfDependency { .. } => "self_dependency",
            Self::TooManyDependencies { .. } => "too_many_dependencies",
            Self::UnknownDependency { .. } => "unknown_dependency",
            Self::CyclicDependency { .. } => "cyclic_dependency",
        }
    }
}

fn is_disallowed_name_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}' // Soft hyphen (Cf)
                | '\u{061C}' // Arabic letter mark (bidi Cf)
                | '\u{180E}' // Mongolian vowel separator (Cf)
                | '\u{200B}'..='\u{200F}' // Zero-width and directional marks (Cf)
                | '\u{2028}'..='\u{2029}' // Line and paragraph separators (Zl/Zp)
                | '\u{202A}'..='\u{202E}' // Bidi embedding and override controls (Cf)
                | '\u{2060}'..='\u{2064}' // Word joiner and invisible operators (Cf)
                | '\u{2066}'..='\u{206F}' // Bidi isolates and deprecated format chars (Cf)
                | '\u{FEFF}' // Byte order mark / zero-width no-break space (Cf)
                | '\u{FFF9}'..='\u{FFFB}' // Interlinear annotation controls (Cf)
                | '\u{E0001}' // Language tag (Cf)
                | '\u{E0020}'..='\u{E007F}' // Unicode tag characters (Cf)
        )
}

fn is_safe_display_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= DecompositionLimits::DEFAULT_MAX_NAME_BYTES
        && !name.chars().any(is_disallowed_name_char)
}

impl fmt::Display for DecompositionValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPlan => formatter.write_str("decomposition plan has no subtasks"),
            Self::TooManySubtasks { count, max } => write!(
                formatter,
                "decomposition plan has {count} subtasks, exceeding maximum of {max}"
            ),
            Self::TooManyLayers { count, max } => write!(
                formatter,
                "decomposition plan has {count} execution layers, exceeding maximum of {max}"
            ),
            Self::EmptySubtaskName { index } => {
                write!(formatter, "subtask at index {index} has an empty name")
            }
            Self::SubtaskNameTooLong { index, bytes, max } => write!(
                formatter,
                "subtask at index {index} name is {bytes} bytes, exceeding maximum of {max} bytes"
            ),
            Self::SubtaskNameControlChar { index } => write!(
                formatter,
                "subtask at index {index} name contains a disallowed control or format character"
            ),
            Self::DuplicateSubtaskName { name } => {
                write!(formatter, "duplicate subtask name `{name}`")
            }
            Self::EmptySubtaskTask { subtask } => {
                write!(formatter, "subtask `{subtask}` has an empty task")
            }
            Self::SubtaskTaskTooLong {
                subtask,
                bytes,
                max,
            } => write!(
                formatter,
                "subtask `{subtask}` task is {bytes} bytes, exceeding maximum of {max} bytes"
            ),
            Self::SelfDependency { subtask } => {
                write!(formatter, "subtask `{subtask}` depends on itself")
            }
            Self::TooManyDependencies {
                subtask,
                count,
                max,
            } => write!(
                formatter,
                "subtask `{subtask}` has {count} dependencies, exceeding maximum of {max}"
            ),
            Self::UnknownDependency {
                subtask,
                dependency,
            } => {
                if is_safe_display_name(dependency) {
                    write!(
                        formatter,
                        "subtask `{subtask}` depends on unknown subtask `{dependency}`"
                    )
                } else {
                    write!(
                        formatter,
                        "subtask `{subtask}` depends on an unknown subtask with an invalid name"
                    )
                }
            }
            Self::CyclicDependency { remaining } => write!(
                formatter,
                "decomposition plan has a dependency cycle: remaining subtasks {}",
                remaining.join(", ")
            ),
        }
    }
}

impl std::error::Error for DecompositionValidationError {}

/// A planner response reduced to subtasks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompositionPlan {
    /// Whether the caller should run the subtasks as a decomposition.
    pub should_decompose: bool,
    /// Subtasks that had a non-empty name and task. Order is the response order.
    pub subtasks: Vec<Subtask>,
    /// The response text passed to [`parse_decomposition`], unchanged.
    #[serde(default)]
    pub raw_response: String,
}

impl DecompositionPlan {
    /// True when every subtask has an empty dependency list.
    ///
    /// An empty plan is parallel: there is no dependency to wait for.
    pub fn is_parallel(&self) -> bool {
        self.subtasks
            .iter()
            .all(|subtask| subtask.depends_on.is_empty())
    }

    /// Group subtasks into waves. A later wave waits for the earlier ones.
    ///
    /// Unique names use [`topological_layers`] with a missing dependency left
    /// blocked and a cycle emitted as the final wave, without sorting inside a
    /// wave. Duplicate names keep every subtask and use the same blocked-until-fallback
    /// rule, still in input order.
    pub fn execution_order(&self) -> Vec<Vec<Subtask>> {
        if self.subtasks.is_empty() {
            return Vec::new();
        }
        if names_are_unique(&self.subtasks) {
            return execution_order_unique(self);
        }
        execution_order_with_duplicate_names(self)
    }

    /// Validate the plan against [`DecompositionLimits::default`] and return
    /// deterministic execution layers in input-preserving topological order.
    pub fn validate(&self) -> Result<Vec<Vec<Subtask>>, DecompositionValidationError> {
        self.validate_with_limits(&DecompositionLimits::default())
    }

    /// Validate all structural bounds against `limits` and compute fail-closed
    /// execution layers using [`topological_layers`].
    ///
    /// Every subtask in a returned layer has all of its dependencies satisfied
    /// by earlier layers, and subtasks within the same layer preserve their
    /// relative order from [`Self::subtasks`].
    pub fn validate_with_limits(
        &self,
        limits: &DecompositionLimits,
    ) -> Result<Vec<Vec<Subtask>>, DecompositionValidationError> {
        if self.subtasks.is_empty() {
            return Err(DecompositionValidationError::EmptyPlan);
        }
        if self.subtasks.len() > limits.max_subtasks {
            return Err(DecompositionValidationError::TooManySubtasks {
                count: self.subtasks.len(),
                max: limits.max_subtasks,
            });
        }

        let mut seen_names = HashSet::with_capacity(self.subtasks.len());
        let mut by_name = HashMap::with_capacity(self.subtasks.len());
        let mut deps: BTreeMap<String, &[String]> = BTreeMap::new();

        for (index, subtask) in self.subtasks.iter().enumerate() {
            if subtask.name.is_empty() {
                return Err(DecompositionValidationError::EmptySubtaskName { index });
            }
            if subtask.name.len() > limits.max_name_bytes {
                return Err(DecompositionValidationError::SubtaskNameTooLong {
                    index,
                    bytes: subtask.name.len(),
                    max: limits.max_name_bytes,
                });
            }
            if subtask.name.chars().any(is_disallowed_name_char) {
                return Err(DecompositionValidationError::SubtaskNameControlChar { index });
            }
            if subtask.name.trim().is_empty() {
                return Err(DecompositionValidationError::EmptySubtaskName { index });
            }
            if !seen_names.insert(subtask.name.as_str()) {
                return Err(DecompositionValidationError::DuplicateSubtaskName {
                    name: subtask.name.clone(),
                });
            }

            if subtask.task.is_empty() {
                return Err(DecompositionValidationError::EmptySubtaskTask {
                    subtask: subtask.name.clone(),
                });
            }
            if subtask.task.len() > limits.max_task_bytes {
                return Err(DecompositionValidationError::SubtaskTaskTooLong {
                    subtask: subtask.name.clone(),
                    bytes: subtask.task.len(),
                    max: limits.max_task_bytes,
                });
            }
            if subtask.task.trim().is_empty() {
                return Err(DecompositionValidationError::EmptySubtaskTask {
                    subtask: subtask.name.clone(),
                });
            }

            if subtask.depends_on.len() > limits.max_dependencies_per_subtask {
                return Err(DecompositionValidationError::TooManyDependencies {
                    subtask: subtask.name.clone(),
                    count: subtask.depends_on.len(),
                    max: limits.max_dependencies_per_subtask,
                });
            }
            if subtask
                .depends_on
                .iter()
                .any(|dependency| dependency == &subtask.name)
            {
                return Err(DecompositionValidationError::SelfDependency {
                    subtask: subtask.name.clone(),
                });
            }

            by_name.insert(subtask.name.as_str(), subtask);
            deps.insert(subtask.name.clone(), subtask.depends_on.as_slice());
        }

        let layer_names = topological_layers(
            self.subtasks.iter().map(|subtask| subtask.name.as_str()),
            &deps,
            UnknownDependencyMode::Error,
            CycleMode::Error,
            false,
        )
        .map_err(|error| match error {
            DagError::DuplicateNode(name) => {
                DecompositionValidationError::DuplicateSubtaskName { name }
            }
            DagError::UnknownDependency { node, dependency } => {
                DecompositionValidationError::UnknownDependency {
                    subtask: node,
                    dependency,
                }
            }
            DagError::Cycle { remaining } => {
                DecompositionValidationError::CyclicDependency { remaining }
            }
        })?;

        if layer_names.len() > limits.max_layers {
            return Err(DecompositionValidationError::TooManyLayers {
                count: layer_names.len(),
                max: limits.max_layers,
            });
        }

        Ok(layer_names
            .into_iter()
            .map(|layer| {
                layer
                    .into_iter()
                    .filter_map(|name| by_name.get(name.as_str()).map(|subtask| (*subtask).clone()))
                    .collect()
            })
            .collect())
    }
}

fn names_are_unique(subtasks: &[Subtask]) -> bool {
    let mut seen = HashSet::with_capacity(subtasks.len());
    subtasks
        .iter()
        .all(|subtask| seen.insert(subtask.name.as_str()))
}

fn execution_order_unique(plan: &DecompositionPlan) -> Vec<Vec<Subtask>> {
    let mut deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut by_name: HashMap<String, Subtask> = HashMap::with_capacity(plan.subtasks.len());
    let mut names = Vec::with_capacity(plan.subtasks.len());
    for subtask in &plan.subtasks {
        names.push(subtask.name.clone());
        deps.insert(subtask.name.clone(), subtask.depends_on.clone());
        by_name.insert(subtask.name.clone(), subtask.clone());
    }

    let Ok(layers) = topological_layers(
        names,
        &deps,
        UnknownDependencyMode::Block,
        CycleMode::Remaining,
        false,
    ) else {
        return vec![plan.subtasks.clone()];
    };

    layers
        .into_iter()
        .map(|wave| {
            wave.into_iter()
                .filter_map(|name| by_name.get(&name).cloned())
                .collect()
        })
        .collect()
}

fn execution_order_with_duplicate_names(plan: &DecompositionPlan) -> Vec<Vec<Subtask>> {
    let mut completed = HashSet::new();
    let mut remaining = plan.subtasks.clone();
    let mut waves = Vec::new();

    while !remaining.is_empty() {
        let mut wave = Vec::new();
        let mut next_remaining = Vec::new();
        for subtask in remaining {
            let ready = subtask
                .depends_on
                .iter()
                .all(|dependency| completed.contains(dependency));
            if ready {
                wave.push(subtask);
            } else {
                next_remaining.push(subtask);
            }
        }
        if wave.is_empty() {
            wave = next_remaining;
            next_remaining = Vec::new();
        }
        for subtask in &wave {
            completed.insert(subtask.name.clone());
        }
        waves.push(wave);
        remaining = next_remaining;
    }

    waves
}

/// Read a decomposition plan from a model response.
///
/// A document that starts with `{` is parsed as one JSON value. Otherwise the
/// first fenced object is used. An invalid fenced object does not fall through
/// to a later object. Prose is scanned at each `{` for one JSON object that
/// contains `should_decompose`. `{` is ASCII, so those indexes stay on a
/// character boundary.
///
/// Fewer than two kept subtasks forces `should_decompose` to false.
pub fn parse_decomposition(response: &str) -> DecompositionPlan {
    let Some(map) = extract_json(response) else {
        return empty_plan(response);
    };
    plan_from_object(map, response)
}

/// Build a deterministic prompt asking a planner model to decompose `task`.
///
/// `max_subtasks` is clamped to `1..=DecompositionLimits::DEFAULT_MAX_SUBTASKS`
/// so callers cannot request zero subtasks or exceed the default validation
/// ceiling. The requested JSON output matches [`parse_decomposition`] and the
/// structural rules enforced by [`DecompositionPlan::validate`].
#[must_use]
pub fn build_decomposition_prompt(task: &str, max_subtasks: usize) -> String {
    let limits = DecompositionLimits::default()
        .with_max_subtasks(max_subtasks.clamp(1, DecompositionLimits::DEFAULT_MAX_SUBTASKS));
    build_decomposition_prompt_with_limits(task, &limits)
}

/// Build a deterministic prompt asking a planner model to decompose `task`
/// under explicit [`DecompositionLimits`].
///
/// `limits.max_subtasks` and `limits.max_layers` are clamped to at least `1`
/// so callers cannot request an empty plan or zero execution layers. Unlike
/// [`build_decomposition_prompt`], custom ceilings above
/// [`DecompositionLimits::DEFAULT_MAX_SUBTASKS`] are preserved. The requested
/// JSON output matches [`parse_decomposition`] and the structural rules
/// enforced by [`DecompositionPlan::validate_with_limits`].
#[must_use]
pub fn build_decomposition_prompt_with_limits(task: &str, limits: &DecompositionLimits) -> String {
    let max_subtasks = limits.max_subtasks.max(1);
    let max_layers = limits.max_layers.max(1);
    format!(
        "Analyze the task below and produce a structured decomposition plan.\n\
         \n\
         ## Constraints\n\
         - Return between 1 and {max_subtasks} subtasks (maximum {max_subtasks}).\n\
         - Set `should_decompose` to `true` only when returning 2 or more genuinely distinct subtasks; otherwise set `should_decompose` to `false` and return 1 subtask.\n\
         - Each subtask `name` must be unique, non-empty, at most {max_name_bytes} bytes, and free of control characters.\n\
         - Each subtask `task` must be non-empty, self-contained, and at most {max_task_bytes} bytes.\n\
         - Set `provider` to `\"auto\"` unless a specific provider (`\"codex\"`, `\"gemini\"`, `\"claude\"`, `\"aliyun\"`, `\"ollama\"`) is clearly best suited.\n\
         - `depends_on` must list only defined subtask `name` values in this plan (at most {max_deps} dependencies per subtask), with no self-dependencies and no dependency cycles.\n\
         - Maximize parallelism and keep the dependency DAG within {max_layers} execution layers.\n\
         \n\
         ## Output Format\n\
         Return ONLY a single valid JSON object matching this exact schema (no markdown code fences or extra prose):\n\
         {{\n\
           \"should_decompose\": true,\n\
           \"subtasks\": [\n\
             {{\n\
               \"name\": \"short_identifier\",\n\
               \"task\": \"self-contained instructions for this subtask\",\n\
               \"provider\": \"auto\",\n\
               \"depends_on\": []\n\
             }}\n\
           ]\n\
         }}\n\
         \n\
         ## Task\n\
         {task}",
        max_name_bytes = limits.max_name_bytes,
        max_task_bytes = limits.max_task_bytes,
        max_deps = limits.max_dependencies_per_subtask,
    )
}

/// Join the original task and each subtask result into one merge prompt.
///
/// Iteration order is preserved. Map callers that sort their keys, such as
/// [`BTreeMap`](std::collections::BTreeMap), therefore show results in key order.
pub fn build_merge_prompt<I, K, V>(original_task: &str, subtask_results: I) -> String
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    // Parts already carry their own trailing newline, and the instructions
    // part starts with a newline. Joining on `\n` is what produces the blank
    // lines between sections.
    let mut parts = vec![
        "The following task was decomposed into subtasks and each was handled \
         by a specialized AI model. Synthesize the results into a single, \
         cohesive response.\n"
            .to_string(),
        format!("## Original Task\n{original_task}\n"),
        "## Subtask Results\n".to_string(),
    ];
    for (name, result) in subtask_results {
        parts.push(format!("### {}\n{}\n", as_text(&name), as_text(&result)));
    }
    parts.push(
        "\n## Instructions\n\
         Combine the above results into a unified response. \
         Resolve any contradictions, remove redundancy, and ensure completeness."
            .to_string(),
    );
    parts.join("\n")
}

fn as_text(value: &impl AsRef<str>) -> &str {
    value.as_ref()
}

fn empty_plan(response: &str) -> DecompositionPlan {
    DecompositionPlan {
        should_decompose: false,
        subtasks: Vec::new(),
        raw_response: response.to_string(),
    }
}

fn plan_from_object(map: Map<String, Value>, response: &str) -> DecompositionPlan {
    let mut should_decompose = map
        .get("should_decompose")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let subtasks = subtasks_from(&map);
    if subtasks.len() <= 1 {
        should_decompose = false;
    }
    DecompositionPlan {
        should_decompose,
        subtasks,
        raw_response: response.to_string(),
    }
}

fn subtasks_from(map: &Map<String, Value>) -> Vec<Subtask> {
    let Some(raw_subtasks) = map.get("subtasks").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut subtasks = Vec::new();
    for entry in raw_subtasks {
        let Value::Object(entry) = entry else {
            continue;
        };
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let Some(task) = entry.get("task").and_then(Value::as_str) else {
            continue;
        };
        if task.is_empty() {
            continue;
        }
        let provider = entry
            .get("provider")
            .and_then(Value::as_str)
            .unwrap_or("auto")
            .to_string();
        let depends_on = match entry.get("depends_on") {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            _ => Vec::new(),
        };
        subtasks.push(Subtask {
            name: name.to_string(),
            task: task.to_string(),
            provider,
            depends_on,
        });
    }
    subtasks
}

enum FenceParse {
    Object(Map<String, Value>),
    Invalid,
    None,
}

fn extract_json(response: &str) -> Option<Map<String, Value>> {
    let trimmed = response.trim();
    if trimmed.starts_with('{') {
        return match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Object(map)) => Some(map),
            _ => None,
        };
    }
    match fenced_object(trimmed) {
        FenceParse::Object(map) => return Some(map),
        FenceParse::Invalid => return None,
        FenceParse::None => {}
    }
    inline_object(trimmed)
}

fn fenced_object(text: &str) -> FenceParse {
    let mut from = 0;
    while let Some(relative) = text[from..].find("```") {
        let open = from + relative;
        let after_open = open + 3;
        let mut rest = &text[after_open..];
        if let Some(after_tag) = rest.strip_prefix("json") {
            let boundary_ok = after_tag.is_empty()
                || after_tag.starts_with(|character: char| character.is_whitespace())
                || after_tag.starts_with('{')
                || after_tag.starts_with("```");
            if boundary_ok {
                rest = after_tag;
            }
        }
        if let Some(close_relative) = rest.find("```") {
            let body = rest[..close_relative].trim();
            if body.starts_with('{') && body.ends_with('}') {
                return match serde_json::from_str::<Value>(body) {
                    Ok(Value::Object(map)) => FenceParse::Object(map),
                    _ => FenceParse::Invalid,
                };
            }
        }
        // The fence marker is ASCII, so moving one byte stays on a char boundary.
        from = open + 1;
    }
    FenceParse::None
}

fn inline_object(text: &str) -> Option<Map<String, Value>> {
    let mut offset = 0;
    while let Some(relative) = text[offset..].find('{') {
        // `{` is ASCII 0x7B, so `start` and `start + 1` are char boundaries.
        let start = offset + relative;
        let mut deserializer = serde_json::Deserializer::from_str(&text[start..]);
        if let Ok(Value::Object(map)) = Value::deserialize(&mut deserializer)
            && map.contains_key("should_decompose")
        {
            return Some(map);
        }
        offset = start + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{
        DECOMPOSE_SYSTEM_PROMPT, DecompositionLimits, DecompositionPlan,
        DecompositionValidationError, Subtask, build_decomposition_prompt,
        build_decomposition_prompt_with_limits, build_merge_prompt, is_disallowed_name_char,
        parse_decomposition,
    };
    use std::collections::BTreeMap;
    use std::error::Error;

    fn sub(name: &str, task: &str, deps: &[&str]) -> Subtask {
        Subtask {
            depends_on: deps.iter().map(|dep| (*dep).to_string()).collect(),
            ..Subtask::new(name, task)
        }
    }

    fn wave_names(waves: &[Vec<Subtask>]) -> Vec<Vec<String>> {
        waves
            .iter()
            .map(|wave| wave.iter().map(|subtask| subtask.name.clone()).collect())
            .collect()
    }

    #[test]
    fn system_prompt_matches_the_planner_text() {
        assert_eq!(DECOMPOSE_SYSTEM_PROMPT.len(), 1010);
        assert_eq!(DECOMPOSE_SYSTEM_PROMPT.chars().count(), 1008);
        assert!(
            DECOMPOSE_SYSTEM_PROMPT
                .starts_with("You are a task decomposition planner for a multi-model AI system.\n")
        );
        assert!(
            DECOMPOSE_SYSTEM_PROMPT
                .contains("Maximize parallelism \u{2014} minimize dependencies between subtasks\n")
        );
        assert!(DECOMPOSE_SYSTEM_PROMPT.ends_with("\"depends_on\": []\n    }\n  ]\n}"));
        assert!(!DECOMPOSE_SYSTEM_PROMPT.ends_with('\n'));
    }

    #[test]
    fn parses_plain_fenced_and_inline_objects() {
        let plain = r#"{"should_decompose": true, "subtasks": [
            {"name": "backend", "task": "Implement REST API endpoints", "provider": "codex", "depends_on": []},
            {"name": "frontend", "task": "Create React UI components", "provider": "gemini"},
            {"name": "review", "task": "Review the implementation", "provider": "claude", "depends_on": ["backend", "frontend"]}
        ]}"#;
        let plan = parse_decomposition(plain);
        assert!(plan.should_decompose);
        assert_eq!(plan.subtasks[0].provider, "codex");
        assert_eq!(plan.subtasks[1].provider, "gemini");
        assert!(plan.subtasks[1].depends_on.is_empty());
        assert_eq!(
            plan.subtasks[2].depends_on,
            vec!["backend".to_string(), "frontend".to_string()]
        );
        assert_eq!(plan.raw_response, plain);

        let fenced = "Here's the decomposition plan:\n```json\n{\"should_decompose\": true, \"subtasks\": [{\"name\": \"analysis\", \"task\": \"Analyze code\", \"provider\": \"claude\"}, {\"name\": \"fix\", \"task\": \"Fix bugs\", \"provider\": \"codex\"}]}\n```\n";
        let plan = parse_decomposition(fenced);
        assert!(plan.should_decompose);
        assert_eq!(plan.subtasks.len(), 2);
        assert_eq!(plan.raw_response, fenced);

        let bare = "note\n```\n{\"should_decompose\": true, \"subtasks\": [{\"name\": \"a\", \"task\": \"A\"}, {\"name\": \"b\", \"task\": \"B\"}]}\n```\n";
        assert!(parse_decomposition(bare).should_decompose);

        let flat = "结论：{\"should_decompose\": false}。";
        let plan = parse_decomposition(flat);
        assert!(!plan.should_decompose);
        assert!(plan.subtasks.is_empty());
        assert_eq!(plan.raw_response, flat);

        let nested = serde_json::json!({
            "should_decompose": true,
            "subtasks": [
                {"name": "甲", "task": "分析方案", "provider": "claude"},
                {"name": "乙", "task": "实现接口", "depends_on": ["甲"]}
            ]
        });
        let response = format!("\u{feff}前文说明 😀 {nested} 结束");
        let plan = parse_decomposition(&response);
        assert!(plan.should_decompose);
        assert_eq!(plan.subtasks[0].name, "甲");
        assert_eq!(plan.subtasks[1].depends_on, vec!["甲".to_string()]);
        assert_eq!(plan.subtasks[1].provider, "auto");
        assert_eq!(plan.raw_response, response);
    }

    #[test]
    fn drops_bad_entries_and_rejects_unusable_documents() {
        for response in [
            "{not json",
            "This is not JSON at all",
            "",
            "  \n",
            "[]",
            "\"str\"",
            "\u{feff}你好😀",
            "😀{not",
        ] {
            let plan = parse_decomposition(response);
            assert!(!plan.should_decompose);
            assert!(plan.subtasks.is_empty());
            assert_eq!(plan.raw_response, response);
        }

        let response = r#"{"should_decompose": true, "subtasks": "nope"}"#;
        assert!(parse_decomposition(response).subtasks.is_empty());

        let response = r#"{"should_decompose": true, "subtasks": [1, {"name": "a", "task": "A"}, {"name": "", "task": "skip"}, {"task": "no name"}, {"name": "no_task"}, {"name": "b", "task": "B", "provider": 7, "depends_on": ["a", 1, null]}]}"#;
        let plan = parse_decomposition(response);
        assert!(plan.should_decompose);
        assert_eq!(plan.subtasks.len(), 2);
        assert_eq!(plan.subtasks[1].provider, "auto");
        assert_eq!(plan.subtasks[1].depends_on, vec!["a".to_string()]);

        let response = r#"{"should_decompose": true, "subtasks": [{"name": "only_one", "task": "Simple task", "provider": "codex"}]}"#;
        assert!(!parse_decomposition(response).should_decompose);

        let bad_fence = "```json\n{ not valid }\n```\n{\"should_decompose\": true, \"subtasks\": [{\"name\": \"a\", \"task\": \"A\"}, {\"name\": \"b\", \"task\": \"B\"}]}";
        assert!(parse_decomposition(bad_fence).subtasks.is_empty());
    }

    #[test]
    fn execution_order_covers_parallel_cycles_and_duplicate_names() {
        let empty = DecompositionPlan {
            should_decompose: false,
            subtasks: Vec::new(),
            raw_response: String::new(),
        };
        assert!(empty.is_parallel());
        assert!(empty.execution_order().is_empty());

        let parallel = DecompositionPlan {
            should_decompose: true,
            subtasks: vec![sub("c", "C", &[]), sub("a", "A", &[]), sub("b", "B", &[])],
            raw_response: String::new(),
        };
        assert!(parallel.is_parallel());
        assert_eq!(
            wave_names(&parallel.execution_order()),
            vec![vec!["c", "a", "b"]]
        );

        let sequential = DecompositionPlan {
            should_decompose: true,
            subtasks: vec![
                sub("a", "A", &[]),
                sub("b", "B", &["a"]),
                sub("c", "C", &["b"]),
                sub("d", "D", &["c"]),
            ],
            raw_response: String::new(),
        };
        assert!(!sequential.is_parallel());
        assert_eq!(
            wave_names(&sequential.execution_order()),
            vec![vec!["a"], vec!["b"], vec!["c"], vec!["d"]],
        );

        let diamond = DecompositionPlan {
            should_decompose: true,
            subtasks: vec![
                sub("a", "A", &[]),
                sub("c", "C", &["a"]),
                sub("b", "B", &["a"]),
                sub("d", "D", &["b", "c"]),
            ],
            raw_response: String::new(),
        };
        assert_eq!(
            wave_names(&diamond.execution_order()),
            vec![vec!["a"], vec!["c", "b"], vec!["d"]],
        );

        let cycle = DecompositionPlan {
            should_decompose: true,
            subtasks: vec![sub("a", "A", &["b"]), sub("b", "B", &["a"])],
            raw_response: String::new(),
        };
        assert_eq!(wave_names(&cycle.execution_order()), vec![vec!["a", "b"]]);

        let blocked = DecompositionPlan {
            should_decompose: true,
            subtasks: vec![
                sub("ready", "Ready", &[]),
                sub("blocked", "Blocked", &["missing"]),
            ],
            raw_response: String::new(),
        };
        assert_eq!(
            wave_names(&blocked.execution_order()),
            vec![vec!["ready"], vec!["blocked"]],
        );

        let duplicates = DecompositionPlan {
            should_decompose: true,
            subtasks: vec![
                sub("same", "First", &[]),
                sub("same", "Second", &["missing"]),
                sub("same", "Third", &[]),
            ],
            raw_response: String::new(),
        };
        let waves = duplicates.execution_order();
        assert_eq!(
            waves
                .iter()
                .map(|wave| {
                    wave.iter()
                        .map(|subtask| subtask.task.as_str())
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>(),
            vec![vec!["First", "Third"], vec!["Second"]],
        );
    }

    #[test]
    fn merge_prompt_preserves_iteration_order_and_blank_lines() {
        let expected = "The following task was decomposed into subtasks and each was handled by a specialized AI model. Synthesize the results into a single, cohesive response.\n\n## Original Task\nBuild a web app\n\n## Subtask Results\n\n### backend\nREST API code here\n\n### frontend\nReact components here\n\n\n## Instructions\nCombine the above results into a unified response. Resolve any contradictions, remove redundancy, and ensure completeness.";
        let ordered = [
            ("backend", "REST API code here"),
            ("frontend", "React components here"),
        ];
        assert_eq!(build_merge_prompt("Build a web app", ordered), expected);

        let mut sorted = BTreeMap::new();
        sorted.insert("frontend".to_string(), "React components here".to_string());
        sorted.insert("backend".to_string(), "REST API code here".to_string());
        assert_eq!(build_merge_prompt("Build a web app", &sorted), expected);

        let empty = build_merge_prompt("T", std::iter::empty::<(&str, &str)>());
        assert_eq!(empty.len(), 333);
        assert!(empty.contains("## Original Task\nT\n\n## Subtask Results\n\n\n## Instructions\n"));
    }

    fn plan_of(subtasks: Vec<Subtask>) -> DecompositionPlan {
        DecompositionPlan {
            should_decompose: subtasks.len() > 1,
            subtasks,
            raw_response: String::new(),
        }
    }

    #[test]
    fn limits_defaults_and_builders_are_consistent() {
        let defaults = DecompositionLimits::default();
        assert_eq!(defaults, DecompositionLimits::new());
        assert_eq!(defaults.max_subtasks, 16);
        assert_eq!(defaults.max_layers, 8);
        assert_eq!(defaults.max_name_bytes, 128);
        assert_eq!(defaults.max_task_bytes, 16_384);
        assert_eq!(defaults.max_dependencies_per_subtask, 16);

        let custom = DecompositionLimits::new()
            .with_max_subtasks(6)
            .with_max_layers(3)
            .with_max_name_bytes(32)
            .with_max_task_bytes(512)
            .with_max_dependencies_per_subtask(4);
        assert_eq!(custom.max_subtasks, 6);
        assert_eq!(custom.max_layers, 3);
        assert_eq!(custom.max_name_bytes, 32);
        assert_eq!(custom.max_task_bytes, 512);
        assert_eq!(custom.max_dependencies_per_subtask, 4);
    }

    #[test]
    fn limits_partial_json_deserialization_falls_back_to_defaults() {
        let empty: DecompositionLimits = serde_json::from_str("{}").expect("empty object");
        assert_eq!(empty, DecompositionLimits::default());

        let only_subtasks: DecompositionLimits =
            serde_json::from_str(r#"{"max_subtasks": 4}"#).expect("partial max_subtasks");
        assert_eq!(
            only_subtasks,
            DecompositionLimits::default().with_max_subtasks(4)
        );

        let subset: DecompositionLimits = serde_json::from_str(
            r#"{"max_layers": 3, "max_name_bytes": 64, "max_dependencies_per_subtask": 2}"#,
        )
        .expect("partial subset");
        assert_eq!(
            subset,
            DecompositionLimits::default()
                .with_max_layers(3)
                .with_max_name_bytes(64)
                .with_max_dependencies_per_subtask(2),
        );

        let full = DecompositionLimits::new()
            .with_max_subtasks(20)
            .with_max_layers(5)
            .with_max_name_bytes(96)
            .with_max_task_bytes(4_096)
            .with_max_dependencies_per_subtask(6);
        let serialized = serde_json::to_string(&full).expect("serialize limits");
        let round_trip: DecompositionLimits =
            serde_json::from_str(&serialized).expect("deserialize full limits");
        assert_eq!(round_trip, full);
    }

    #[test]
    fn validate_rejects_empty_plan_and_subtask_count_overflow() {
        let empty = plan_of(Vec::new());
        assert_eq!(
            empty.validate(),
            Err(DecompositionValidationError::EmptyPlan)
        );

        let limits = DecompositionLimits::new().with_max_subtasks(2);
        let at_limit = plan_of(vec![sub("a", "Task A", &[]), sub("b", "Task B", &[])]);
        assert!(at_limit.validate_with_limits(&limits).is_ok());

        let over_limit = plan_of(vec![
            sub("a", "Task A", &[]),
            sub("b", "Task B", &[]),
            sub("c", "Task C", &[]),
        ]);
        assert_eq!(
            over_limit.validate_with_limits(&limits),
            Err(DecompositionValidationError::TooManySubtasks { count: 3, max: 2 }),
        );
    }

    #[test]
    fn validate_rejects_invalid_and_duplicate_subtask_names() {
        let empty_name = plan_of(vec![sub("valid", "Task", &[]), sub("", "Task", &[])]);
        assert_eq!(
            empty_name.validate(),
            Err(DecompositionValidationError::EmptySubtaskName { index: 1 }),
        );

        let blank_name = plan_of(vec![sub("   ", "Task", &[])]);
        assert_eq!(
            blank_name.validate(),
            Err(DecompositionValidationError::EmptySubtaskName { index: 0 }),
        );

        for bad_name in [
            "step\n1",
            "step\r1",
            "step\t1",
            "step\0id",
            "\u{001b}[31mred",
            "del\u{007f}char",
            "c1\u{0085}nel",
            "soft\u{00ad}hyphen",
            "alm\u{061c}bidi",
            "mvs\u{180e}sep",
            "zwsp\u{200b}id",
            "zwnj\u{200c}id",
            "zwj\u{200d}id",
            "lrm\u{200e}id",
            "rlm\u{200f}id",
            "ls\u{2028}line",
            "ps\u{2029}para",
            "lre\u{202a}embed",
            "rle\u{202b}embed",
            "pdf\u{202c}pop",
            "lro\u{202d}override",
            "rlo\u{202e}spoof",
            "wj\u{2060}joiner",
            "lri\u{2066}isolate",
            "rli\u{2067}isolate",
            "fsi\u{2068}isolate",
            "pdi\u{2069}isolate",
            "deprecated\u{206a}fmt",
            "\u{feff}bom_prefix",
            "anno\u{fff9}anchor",
            "tag\u{e0001}lang",
            "tag\u{e0041}hidden",
        ] {
            let control_plan = plan_of(vec![sub(bad_name, "Task", &[])]);
            assert_eq!(
                control_plan.validate(),
                Err(DecompositionValidationError::SubtaskNameControlChar { index: 0 }),
                "expected control/format-char error for {bad_name:?}",
            );
        }

        // Ordinary ASCII and non-ASCII Unicode identifiers remain valid.
        let unicode_plan = plan_of(vec![
            sub("step_1", "Task 1", &[]),
            sub("甲", "任务甲", &["step_1"]),
            sub("analyse-données", "Task 3", &["甲"]),
        ]);
        assert!(unicode_plan.validate().is_ok());

        let name_limits = DecompositionLimits::new().with_max_name_bytes(8);
        let exact_name = plan_of(vec![sub("12345678", "Task", &[])]);
        assert!(exact_name.validate_with_limits(&name_limits).is_ok());

        let oversized_name = plan_of(vec![sub("123456789", "Task", &[])]);
        assert_eq!(
            oversized_name.validate_with_limits(&name_limits),
            Err(DecompositionValidationError::SubtaskNameTooLong {
                index: 0,
                bytes: 9,
                max: 8,
            }),
        );

        let duplicate = plan_of(vec![
            sub("shared", "First", &[]),
            sub("other", "Middle", &[]),
            sub("shared", "Second", &[]),
        ]);
        assert_eq!(
            duplicate.validate(),
            Err(DecompositionValidationError::DuplicateSubtaskName {
                name: "shared".to_string(),
            }),
        );
    }

    #[test]
    fn validate_rejects_empty_and_oversized_tasks() {
        let empty_task = plan_of(vec![sub("step_a", "", &[])]);
        assert_eq!(
            empty_task.validate(),
            Err(DecompositionValidationError::EmptySubtaskTask {
                subtask: "step_a".to_string(),
            }),
        );

        let whitespace_task = plan_of(vec![sub("step_b", "  \n\t  ", &[])]);
        assert_eq!(
            whitespace_task.validate(),
            Err(DecompositionValidationError::EmptySubtaskTask {
                subtask: "step_b".to_string(),
            }),
        );

        let task_limits = DecompositionLimits::new().with_max_task_bytes(10);
        let exact_task = plan_of(vec![sub("step_c", "0123456789", &[])]);
        assert!(exact_task.validate_with_limits(&task_limits).is_ok());

        let long_task = plan_of(vec![sub("step_d", "0123456789a", &[])]);
        assert_eq!(
            long_task.validate_with_limits(&task_limits),
            Err(DecompositionValidationError::SubtaskTaskTooLong {
                subtask: "step_d".to_string(),
                bytes: 11,
                max: 10,
            }),
        );
    }

    #[test]
    fn validate_rejects_self_unknown_excess_dependencies_cycles_and_layer_overflow() {
        let self_dep = plan_of(vec![
            sub("a", "Task A", &[]),
            sub("b", "Task B", &["a", "b"]),
        ]);
        assert_eq!(
            self_dep.validate(),
            Err(DecompositionValidationError::SelfDependency {
                subtask: "b".to_string(),
            }),
        );

        let dep_limits = DecompositionLimits::new().with_max_dependencies_per_subtask(2);
        let exact_deps = plan_of(vec![
            sub("a", "A", &[]),
            sub("b", "B", &[]),
            sub("c", "C", &["a", "b"]),
        ]);
        assert!(exact_deps.validate_with_limits(&dep_limits).is_ok());

        let excess_deps = plan_of(vec![
            sub("a", "A", &[]),
            sub("b", "B", &[]),
            sub("c", "C", &[]),
            sub("d", "D", &["a", "b", "c"]),
        ]);
        assert_eq!(
            excess_deps.validate_with_limits(&dep_limits),
            Err(DecompositionValidationError::TooManyDependencies {
                subtask: "d".to_string(),
                count: 3,
                max: 2,
            }),
        );

        let unknown_dep = plan_of(vec![
            sub("a", "Task A", &[]),
            sub("b", "Task B", &["a", "ghost"]),
        ]);
        assert_eq!(
            unknown_dep.validate(),
            Err(DecompositionValidationError::UnknownDependency {
                subtask: "b".to_string(),
                dependency: "ghost".to_string(),
            }),
        );

        let two_node_cycle = plan_of(vec![sub("b", "Task B", &["a"]), sub("a", "Task A", &["b"])]);
        assert_eq!(
            two_node_cycle.validate(),
            Err(DecompositionValidationError::CyclicDependency {
                remaining: vec!["a".to_string(), "b".to_string()],
            }),
        );

        let three_node_cycle = plan_of(vec![
            sub("root", "Root", &[]),
            sub("c", "Task C", &["b"]),
            sub("a", "Task A", &["root", "c"]),
            sub("b", "Task B", &["a"]),
        ]);
        assert_eq!(
            three_node_cycle.validate(),
            Err(DecompositionValidationError::CyclicDependency {
                remaining: vec!["a".to_string(), "b".to_string(), "c".to_string()],
            }),
        );

        let layer_limits = DecompositionLimits::new().with_max_layers(2);
        let two_layers = plan_of(vec![sub("a", "A", &[]), sub("b", "B", &["a"])]);
        assert!(two_layers.validate_with_limits(&layer_limits).is_ok());

        let three_layers = plan_of(vec![
            sub("a", "A", &[]),
            sub("b", "B", &["a"]),
            sub("c", "C", &["b"]),
        ]);
        assert_eq!(
            three_layers.validate_with_limits(&layer_limits),
            Err(DecompositionValidationError::TooManyLayers { count: 3, max: 2 }),
        );
    }

    #[test]
    fn validation_error_display_never_leaks_sensitive_task_or_unsafe_identifiers() {
        let secret = "SENSITIVE_CANARY_CREDENTIAL_VALUE_98765";
        let tiny_limits = DecompositionLimits::new()
            .with_max_subtasks(2)
            .with_max_layers(1)
            .with_max_name_bytes(48)
            .with_max_task_bytes(64)
            .with_max_dependencies_per_subtask(1);

        let failing_plans = vec![
            plan_of(Vec::new()),
            plan_of(vec![
                sub("s1", secret, &[]),
                sub("s2", secret, &[]),
                sub("s3", secret, &[]),
            ]),
            plan_of(vec![sub("s1", secret, &[]), sub("s2", secret, &["s1"])]),
            plan_of(vec![sub("", secret, &[])]),
            plan_of(vec![sub(&format!("long_prefix_{secret}"), secret, &[])]),
            plan_of(vec![sub(&format!("c\n{secret}"), secret, &[])]),
            plan_of(vec![sub(&format!("bidi\u{202e}{secret}"), secret, &[])]),
            plan_of(vec![sub("dup", secret, &[]), sub("dup", secret, &[])]),
            plan_of(vec![sub("empty_body", "   ", &[])]),
            plan_of(vec![sub("huge_body", &secret.repeat(2), &[])]),
            plan_of(vec![sub("self_ref", secret, &["self_ref"])]),
            plan_of(vec![
                sub("s1", secret, &[]),
                sub("s2", secret, &["s1", "extra"]),
            ]),
            plan_of(vec![sub("u1", secret, &["missing_step"])]),
            plan_of(vec![sub("u2", secret, &[&format!("bad\n{secret}")])]),
            plan_of(vec![sub("u3", secret, &[&format!("bad\u{202e}{secret}")])]),
            plan_of(vec![sub("u4", secret, &[&format!("bad\u{200b}{secret}")])]),
            plan_of(vec![sub("u5", secret, &[&secret.repeat(5)])]),
            plan_of(vec![sub("c1", secret, &["c2"]), sub("c2", secret, &["c1"])]),
        ];

        let mut seen_kinds = BTreeMap::new();
        for candidate in &failing_plans {
            let Err(err) = candidate.validate_with_limits(&tiny_limits) else {
                panic!("expected validation error for candidate plan");
            };
            let rendered = err.to_string();
            assert!(
                !rendered.contains(secret),
                "Display output leaked secret marker: {rendered}"
            );
            assert!(
                !rendered.chars().any(is_disallowed_name_char),
                "Display output contained disallowed control/format character: {rendered:?}"
            );
            let dyn_err: &dyn Error = &err;
            assert_eq!(dyn_err.to_string(), rendered);
            assert!(dyn_err.source().is_none());
            *seen_kinds.entry(err.as_str()).or_insert(0usize) += 1;
        }

        // Verify all 13 error categories were exercised by the redaction sweep.
        assert_eq!(seen_kinds.len(), 13);
    }

    #[test]
    fn validate_orders_multilayer_and_diamond_dags_deterministically() {
        let single = DecompositionPlan {
            should_decompose: false,
            subtasks: vec![sub("solo", "Handle focused work", &[])],
            raw_response: String::new(),
        };
        assert_eq!(
            single.validate().map(|layers| wave_names(&layers)),
            Ok(vec![vec!["solo".to_string()]]),
        );

        let diamond_ab = plan_of(vec![
            sub("A", "Prepare schema", &[]),
            sub("B", "Build service", &["A"]),
            sub("C", "Build UI", &["A"]),
            sub("D", "Run integration checks", &["B", "C"]),
        ]);
        let first = diamond_ab.validate();
        let second = diamond_ab.validate();
        assert_eq!(first, second);
        assert_eq!(
            first.as_ref().map(|layers| wave_names(layers)),
            Ok(vec![
                vec!["A".to_string()],
                vec!["B".to_string(), "C".to_string()],
                vec!["D".to_string()],
            ]),
        );
        assert_eq!(first, Ok(diamond_ab.execution_order()));

        // Reversing B and C in input order deterministically preserves [C, B] in layer 1.
        let diamond_cb = plan_of(vec![
            sub("A", "Prepare schema", &[]),
            sub("C", "Build UI", &["A"]),
            sub("B", "Build service", &["A"]),
            sub("D", "Run integration checks", &["B", "C"]),
        ]);
        assert_eq!(
            diamond_cb.validate().map(|layers| wave_names(&layers)),
            Ok(vec![
                vec!["A".to_string()],
                vec!["C".to_string(), "B".to_string()],
                vec!["D".to_string()],
            ]),
        );

        // Even when dependents appear before dependencies in input order, layers stay valid.
        let reverse_declared = plan_of(vec![
            sub("D", "Join", &["B", "C"]),
            sub("C", "Right", &["A"]),
            sub("B", "Left", &["A"]),
            sub("A", "Root", &[]),
        ]);
        assert_eq!(
            reverse_declared
                .validate()
                .map(|layers| wave_names(&layers)),
            Ok(vec![
                vec!["A".to_string()],
                vec!["C".to_string(), "B".to_string()],
                vec!["D".to_string()],
            ]),
        );

        // 4-layer mixed parallel DAG with cross-layer dependencies.
        let multi_layer = plan_of(vec![
            sub("spec", "Write spec", &[]),
            sub("assets", "Collect assets", &[]),
            sub("api", "Implement API", &["spec"]),
            sub("theme", "Design theme", &["spec", "assets"]),
            sub("ui", "Connect UI", &["api", "theme"]),
            sub("docs", "Document API", &["api"]),
            sub("verify", "End-to-end check", &["ui", "docs", "assets"]),
        ]);
        assert_eq!(
            multi_layer.validate().map(|layers| wave_names(&layers)),
            Ok(vec![
                vec!["spec".to_string(), "assets".to_string()],
                vec!["api".to_string(), "theme".to_string()],
                vec!["ui".to_string(), "docs".to_string()],
                vec!["verify".to_string()],
            ]),
        );
    }

    #[test]
    fn build_decomposition_prompt_is_deterministic_clamped_and_matches_parser_contract() {
        let task = "Design and implement a rate-limited webhook dispatcher";
        let p_four_a = build_decomposition_prompt(task, 4);
        let p_four_b = build_decomposition_prompt(task, 4);
        assert_eq!(p_four_a, p_four_b);
        assert!(p_four_a.contains("Return between 1 and 4 subtasks (maximum 4)."));
        assert!(p_four_a.ends_with(&format!("## Task\n{task}")));

        // 0 clamps up to 1; values above DEFAULT_MAX_SUBTASKS clamp down to 16.
        let p_zero = build_decomposition_prompt(task, 0);
        let p_one = build_decomposition_prompt(task, 1);
        assert_eq!(p_zero, p_one);
        assert!(p_zero.contains("Return between 1 and 1 subtasks (maximum 1)."));

        let p_default_max =
            build_decomposition_prompt(task, DecompositionLimits::DEFAULT_MAX_SUBTASKS);
        let p_huge = build_decomposition_prompt(task, 999);
        let p_usize_max = build_decomposition_prompt(task, usize::MAX);
        assert_eq!(p_huge, p_default_max);
        assert_eq!(p_usize_max, p_default_max);
        assert!(p_huge.contains("Return between 1 and 16 subtasks (maximum 16)."));

        // The schema embedded in the prompt is itself valid JSON accepted by
        // parse_decomposition and DecompositionPlan::validate.
        let parsed_example = parse_decomposition(&p_four_a);
        assert!(!parsed_example.should_decompose);
        assert_eq!(parsed_example.subtasks.len(), 1);
        assert_eq!(parsed_example.subtasks[0].name, "short_identifier");
        assert_eq!(parsed_example.subtasks[0].provider, "auto");
        assert!(parsed_example.subtasks[0].depends_on.is_empty());
        assert!(parsed_example.validate().is_ok());
    }

    #[test]
    fn build_decomposition_prompt_with_limits_reflects_custom_limits_and_clamps_minimums() {
        let task = "Split migration into independent service updates";

        // Default limits match build_decomposition_prompt at DEFAULT_MAX_SUBTASKS.
        assert_eq!(
            build_decomposition_prompt_with_limits(task, &DecompositionLimits::default()),
            build_decomposition_prompt(task, DecompositionLimits::DEFAULT_MAX_SUBTASKS),
        );

        let custom = DecompositionLimits::new()
            .with_max_subtasks(24)
            .with_max_layers(4)
            .with_max_name_bytes(64)
            .with_max_task_bytes(4_096)
            .with_max_dependencies_per_subtask(3);
        let prompt_a = build_decomposition_prompt_with_limits(task, &custom);
        let prompt_b = build_decomposition_prompt_with_limits(task, &custom);
        assert_eq!(prompt_a, prompt_b);
        assert!(prompt_a.contains("Return between 1 and 24 subtasks (maximum 24)."));
        assert!(prompt_a.contains("at most 64 bytes, and free of control characters."));
        assert!(prompt_a.contains("self-contained, and at most 4096 bytes."));
        assert!(prompt_a.contains("at most 3 dependencies per subtask"));
        assert!(prompt_a.contains("within 4 execution layers."));
        assert!(prompt_a.ends_with(&format!("## Task\n{task}")));

        // Zero subtasks and zero layers clamp up to 1.
        let zeroed = DecompositionLimits::new()
            .with_max_subtasks(0)
            .with_max_layers(0);
        let clamped = build_decomposition_prompt_with_limits(task, &zeroed);
        assert!(clamped.contains("Return between 1 and 1 subtasks (maximum 1)."));
        assert!(clamped.contains("within 1 execution layers."));

        let parsed_example = parse_decomposition(&prompt_a);
        assert!(parsed_example.validate_with_limits(&custom).is_ok());
    }
}
