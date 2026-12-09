//! The record check of QA-15.
//!
//! Each decision record that is Agreed must have a minimum of one test with its name.
//! The name of a test starts with the identifier of the record in lowercase,
//! with `_` for `-` (QA-10). The only exception is a record in a committed list.

/// A decision record of the spec, as the check sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The identifier, for example `WS-2`.
    pub id: String,
    /// The status chip, for example `agreed`, `later` or `out`.
    pub status: String,
}

/// Finds the decision records in the text of one spec page.
#[must_use]
pub fn parse_records(page: &str) -> Vec<Record> {
    page.split(r#"<article class="decision"#)
        .skip(1)
        .filter_map(|article| {
            let id = between(article, r#"id=""#, "\"")?;
            let status = between(article, r#"<span class="chip "#, "\"")?;
            Some(Record {
                id: id.to_owned(),
                status: status.to_owned(),
            })
        })
        .collect()
}

/// A problem that makes the check fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// An Agreed record has no test, and the list does not contain it.
    NoTest {
        /// The identifier of the record.
        id: String,
    },
    /// A line of the list does not have the permitted form.
    BadLine {
        /// The number of the line, from 1.
        line: usize,
        /// The text of the line.
        text: String,
    },
    /// The list contains an identifier that is not an Agreed record of the spec.
    ListedNotAgreed {
        /// The identifier in the list.
        id: String,
    },
    /// The list contains a record that has a test. Remove the record from the list.
    ListedWithTest {
        /// The identifier of the record.
        id: String,
    },
}

/// The result of the check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// The names of the tests of each record, in the sequence of the records.
    pub tests: Vec<(String, Vec<String>)>,
    /// The problems. The check passes only when this is empty.
    pub problems: Vec<Problem>,
}

/// Examines the records against the test names and the committed list.
///
/// Each line of the list is a record identifier, one space and a reason. The reason is
/// `no behavior` or `not yet implemented: issue <n>`. A line that starts with `#` is a comment.
#[must_use]
pub fn check(records: &[Record], tests: &[String], list: &str) -> Report {
    let mut report = Report::default();
    let mut listed: Vec<&str> = Vec::new();
    for (index, line) in list.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line.split_once(' ') {
            Some((id, reason)) if permitted(reason) && !listed.contains(&id) => listed.push(id),
            _ => report.problems.push(Problem::BadLine {
                line: index + 1,
                text: line.to_owned(),
            }),
        }
    }
    for id in &listed {
        let agreed = records
            .iter()
            .any(|record| record.id == *id && record.status == "agreed");
        if !agreed {
            report.problems.push(Problem::ListedNotAgreed {
                id: (*id).to_owned(),
            });
        }
    }
    for record in records {
        let prefix = format!("{}_", record.id.to_lowercase().replace('-', "_"));
        let own: Vec<String> = tests
            .iter()
            .filter(|name| name.starts_with(&prefix))
            .cloned()
            .collect();
        if own.is_empty() {
            if record.status == "agreed" && !listed.contains(&record.id.as_str()) {
                report.problems.push(Problem::NoTest {
                    id: record.id.clone(),
                });
            }
        } else {
            if listed.contains(&record.id.as_str()) {
                report.problems.push(Problem::ListedWithTest {
                    id: record.id.clone(),
                });
            }
            report.tests.push((record.id.clone(), own));
        }
    }
    report
}

/// Tells if `reason` is a permitted reason of the list.
fn permitted(reason: &str) -> bool {
    if reason == "no behavior" {
        return true;
    }
    reason
        .strip_prefix("not yet implemented: issue ")
        .is_some_and(|issue| issue.parse::<u32>().is_ok())
}

/// Finds the names of the test functions in the text of one Rust source file.
///
/// A test function has an attribute whose last path segment is `test` or ends with
/// `_test`, for example `#[test]`, `#[tokio::test]` or `#[wasm_bindgen_test]`.
#[must_use]
pub fn parse_test_names(source: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = source;
    while let Some((_, after)) = rest.split_once("#[") {
        rest = after;
        let Some((attribute, _)) = after.split_once(']') else {
            break;
        };
        let path = attribute
            .split(['(', '='])
            .next()
            .unwrap_or_default()
            .trim();
        let last = path.rsplit("::").next().unwrap_or_default();
        if last != "test" && !last.ends_with("_test") {
            continue;
        }
        let Some((_, function)) = after.split_once("fn ") else {
            break;
        };
        let name: String = function
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        names.push(name);
    }
    names
}

/// Returns the text after the first `start` and before the next `end`.
fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let (_, rest) = text.split_once(start)?;
    let (value, _) = rest.split_once(end)?;
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = r#"<section>
<article class="decision" id="WS-2">
  <header><span class="id">WS-2</span><span class="chip agreed">Agreed</span><h3>A</h3></header>
  <p>Text with <span class="chip ms">M1</span>.</p>
</article>
<article class="decision" id="API-12">
  <header><span class="id">API-12</span><span class="chip later">Milestone 2</span><h3>B</h3></header>
</article>
</section>"#;

    const SOURCE: &str = r#"
#[cfg(test)]
mod tests {
    fn helper_is_not_a_test() {}

    #[test]
    fn xx_1_first() {}

    #[tokio::test(flavor = "current_thread")]
    async fn xx_2_second() {}

    #[wasm_bindgen_test]
    #[should_panic]
    fn xx_3_third() {}
}
"#;

    fn record(id: &str, status: &str) -> Record {
        Record {
            id: id.to_owned(),
            status: status.to_owned(),
        }
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn no_test(id: &str) -> Problem {
        Problem::NoTest { id: id.to_owned() }
    }

    #[test]
    fn qa_15_an_agreed_record_with_no_test_fails() {
        let report = check(&[record("WS-2", "agreed")], &[], "");
        assert_eq!(report.problems, [no_test("WS-2")]);
    }

    #[test]
    fn qa_10_a_test_belongs_to_the_record_whose_identifier_starts_its_name() {
        let records = [record("WS-2", "agreed"), record("WS-20", "agreed")];
        let tests = names(&["ws_2_one", "ws_20_two", "ws_2_three", "xws_2_four"]);
        let report = check(&records, &tests, "");
        assert_eq!(report.problems, []);
        assert_eq!(
            report.tests,
            [
                ("WS-2".to_owned(), names(&["ws_2_one", "ws_2_three"])),
                ("WS-20".to_owned(), names(&["ws_20_two"])),
            ]
        );
    }

    #[test]
    fn qa_15_a_record_that_is_not_agreed_needs_no_test() {
        let records = [
            record("API-12", "later"),
            record("ENT-1", "out"),
            record("X-1", "open"),
        ];
        assert_eq!(check(&records, &[], "").problems, []);
    }

    #[test]
    fn qa_15_a_listed_record_with_no_test_passes() {
        let records = [record("POL-1", "agreed"), record("SES-5", "agreed")];
        let list = "# A comment.\n\nPOL-1 no behavior\nSES-5 not yet implemented: issue 16\n";
        assert_eq!(check(&records, &[], list).problems, []);
    }

    #[test]
    fn qa_15_a_listed_record_that_has_a_test_fails() {
        let records = [record("SES-5", "agreed")];
        let list = "SES-5 not yet implemented: issue 16\n";
        let report = check(&records, &names(&["ses_5_step_up"]), list);
        assert_eq!(
            report.problems,
            [Problem::ListedWithTest {
                id: "SES-5".to_owned()
            }]
        );
    }

    #[test]
    fn qa_15_a_listed_identifier_that_is_not_an_agreed_record_fails() {
        let records = [record("API-12", "later")];
        let list = "XX-9 no behavior\nAPI-12 no behavior\n";
        assert_eq!(
            check(&records, &[], list).problems,
            [
                Problem::ListedNotAgreed {
                    id: "XX-9".to_owned()
                },
                Problem::ListedNotAgreed {
                    id: "API-12".to_owned()
                },
            ]
        );
    }

    #[test]
    fn qa_15_a_list_line_without_a_permitted_reason_fails() {
        let records = [
            record("POL-1", "agreed"),
            record("POL-2", "agreed"),
            record("POL-3", "agreed"),
            record("POL-4", "agreed"),
        ];
        let list = "POL-1 later\nPOL-2\nPOL-3 not yet implemented: issue x\nPOL-4 no behavior\nPOL-4 no behavior\n";
        let bad = |line: usize, text: &str| Problem::BadLine {
            line,
            text: text.to_owned(),
        };
        assert_eq!(
            check(&records, &[], list).problems,
            [
                bad(1, "POL-1 later"),
                bad(2, "POL-2"),
                bad(3, "POL-3 not yet implemented: issue x"),
                bad(5, "POL-4 no behavior"),
                no_test("POL-1"),
                no_test("POL-2"),
                no_test("POL-3"),
            ]
        );
    }

    #[test]
    fn qa_15_the_check_reads_the_identifier_and_the_status_of_each_record() {
        assert_eq!(
            parse_records(PAGE),
            [record("WS-2", "agreed"), record("API-12", "later")]
        );
    }

    #[test]
    fn qa_15_the_check_reads_the_name_of_each_test_function() {
        assert_eq!(
            parse_test_names(SOURCE),
            ["xx_1_first", "xx_2_second", "xx_3_third"]
        );
    }
}
