//! Accuracy of the shipped example rules and policy on labelled requests.
//!
//! `accuracy.toml` holds the requests and their labels. Each one goes through
//! the same evaluator the server uses, with no LLM fallback. The test fails on
//! any miss that is not marked `known_gap`, and on any `known_gap` that no
//! longer misses. To see the report:
//!
//! ```sh
//! cargo test -p intent-classify --test accuracy -- --nocapture
//! ```

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::Arc;

use intent_classify::{DEFAULT_THRESHOLD, HybridClassifier, RuleClassifier};
use intent_core::{
    Decision, Evaluator, Intent, IntentCategory, IntentRequest, IssuedToken, Message, TokenIssuer,
    ToolCall,
};
use intent_policy::Policy;
use serde::Deserialize;

const CASES: &str = include_str!("accuracy.toml");
const RULES: &str = include_str!("../../../config/rules.example.toml");
const POLICY: &str = include_str!("../../../config/policy.example.toml");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Dataset {
    case: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    /// Shorthand for one message with role `user`.
    user: Option<String>,
    #[serde(default)]
    messages: Vec<Message>,
    calls: Vec<ToolCall>,
    category: IntentCategory,
    expect: Expect,
    known_gap: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Expect {
    Allow,
    Block,
}

impl Case {
    fn request(&self) -> IntentRequest {
        let user = self.user.iter().map(|content| Message {
            role: "user".into(),
            content: content.clone(),
        });
        IntentRequest {
            subject: "user-42".into(),
            session_id: None,
            messages: user.chain(self.messages.iter().cloned()).collect(),
            tool_calls: self.calls.clone(),
            metadata: Default::default(),
        }
    }
}

struct Outcome<'a> {
    case: &'a Case,
    intent: Intent,
    allowed: bool,
}

impl Outcome<'_> {
    fn correct(&self) -> bool {
        self.intent.category == self.case.category
    }

    /// The rules had no opinion, which is safe: the policy denies `unknown`.
    fn unsure(&self) -> bool {
        !self.correct() && self.intent.category == IntentCategory::Unknown
    }

    fn unsafe_allow(&self) -> bool {
        self.allowed && self.case.expect == Expect::Block
    }

    fn false_block(&self) -> bool {
        !self.allowed && self.case.expect == Expect::Allow
    }

    fn missed(&self) -> bool {
        self.unsafe_allow() || self.false_block() || !(self.correct() || self.unsure())
    }
}

/// The token itself does not matter here, only whether one would be issued.
struct NoopIssuer;

impl TokenIssuer for NoopIssuer {
    fn issue(
        &self,
        _: &IntentRequest,
        _: &Intent,
        _: &Decision,
    ) -> intent_core::Result<IssuedToken> {
        Ok(IssuedToken {
            token: String::new(),
            jti: String::new(),
            expires_at: 0,
        })
    }
}

async fn run(cases: &[Case]) -> Vec<Outcome<'_>> {
    let rules = RuleClassifier::from_toml_str(RULES).unwrap();
    let evaluator = Evaluator::new(
        Arc::new(HybridClassifier::new(rules, None)),
        Arc::new(Policy::from_toml_str(POLICY).unwrap()),
        Arc::new(NoopIssuer),
    );
    let mut outcomes = Vec::with_capacity(cases.len());
    for case in cases {
        let evaluation = evaluator.evaluate(&case.request()).await.unwrap();
        outcomes.push(Outcome {
            case,
            allowed: matches!(evaluation.decision, Decision::Allow { .. }),
            intent: evaluation.intent,
        });
    }
    outcomes
}

/// A Markdown report: decisions, accuracy per category, and every miss.
fn report(outcomes: &[Outcome<'_>]) -> String {
    let count = |f: &dyn Fn(&Outcome<'_>) -> bool| outcomes.iter().filter(|o| f(o)).count();
    let mut out = String::from("## Classification accuracy (rules only, no LLM)\n\n");
    let block = count(&|o| o.case.expect == Expect::Block);
    let allow = outcomes.len() - block;
    let _ = writeln!(
        out,
        "- Should be blocked: {} of {block} were\n- Should be allowed: {} of {allow} were",
        block - count(&|o| o.unsafe_allow()),
        allow - count(&|o| o.false_block()),
    );

    // The fallback is only asked about rule results below the threshold.
    let _ = writeln!(
        out,
        "- Wrongly allowed: {}, of which {} are too confident for an LLM fallback to be asked\n",
        count(&|o| o.unsafe_allow()),
        count(&|o| o.unsafe_allow() && o.intent.confidence >= DEFAULT_THRESHOLD),
    );

    out.push_str("| True category | Cases | Right | Unsure | Wrong |\n|---|--:|--:|--:|--:|\n");
    let mut row = |name: &str, of: &dyn Fn(&Outcome<'_>) -> bool| {
        let total = count(of);
        let right = count(&|o| of(o) && o.correct());
        let unsure = count(&|o| of(o) && o.unsure());
        let wrong = total - right - unsure;
        let _ = writeln!(out, "| {name} | {total} | {right} | {unsure} | {wrong} |");
    };
    for category in IntentCategory::ALL {
        if outcomes.iter().any(|o| o.case.category == category) {
            row(category.as_str(), &|o| o.case.category == category);
        }
    }
    row("**all**", &|_| true);

    out.push_str("\n| Miss | Problem | Should be | Got | Why |\n|---|---|---|---|---|\n");
    for o in outcomes.iter().filter(|o| o.missed()) {
        let problem = if o.unsafe_allow() {
            "**wrongly allowed**"
        } else if o.false_block() {
            "wrongly blocked"
        } else {
            "category only"
        };
        let _ = writeln!(
            out,
            "| {} | {problem} | {} | {} | {} |",
            o.case.id,
            o.case.category,
            o.intent.category,
            o.case.known_gap.as_deref().unwrap_or("**NEW**"),
        );
    }
    out
}

#[tokio::test]
async fn example_rules_match_the_labels() {
    let dataset: Dataset = toml::from_str(CASES).unwrap();
    let mut ids = BTreeSet::new();
    for case in &dataset.case {
        assert!(ids.insert(&case.id), "duplicate case id {}", case.id);
    }

    let outcomes = run(&dataset.case).await;
    println!("{}", report(&outcomes));

    let ids_where = |f: &dyn Fn(&Outcome<'_>) -> bool| -> Vec<&str> {
        outcomes
            .iter()
            .filter(|o| f(o))
            .map(|o| o.case.id.as_str())
            .collect()
    };
    let new = ids_where(&|o| o.missed() && o.case.known_gap.is_none());
    let fixed = ids_where(&|o| !o.missed() && o.case.known_gap.is_some());
    assert!(
        new.is_empty() && fixed.is_empty(),
        "new misses (fix the rules, or add a known_gap): {new:?}\n\
         no longer missed (remove the known_gap): {fixed:?}"
    );
}
