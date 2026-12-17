//! The route check of QA-15: the route tables of the spec and the route table of the code
//! name the same routes.
//!
//! A route of the spec that the code does not have must have a mark for a later milestone
//! in its table, or be in a committed list. The check examines the two directions, thus a
//! mark and a line of the list cannot stay after the route exists.

/// A route of a table in the spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecRoute {
    /// The method, one space and the path, for example `GET /v1/session`.
    pub route: String,
    /// The table or the page gives a milestone after milestone 1.
    pub later: bool,
}

/// A problem that makes the check fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// The spec has the route for this milestone, and the code does not have it.
    NotInCode {
        /// The method and the path.
        route: String,
    },
    /// The code has the route, and no table of the spec has it.
    NotInSpec {
        /// The method and the path.
        route: String,
    },
    /// The spec marks the route for a later milestone, and the code has it. Remove the mark.
    LaterInCode {
        /// The method and the path.
        route: String,
    },
    /// The list has the route, and the code has it. Remove the line.
    ListedInCode {
        /// The method and the path.
        route: String,
    },
    /// The list has the route, and no table of the spec has it for this milestone.
    ListedNotInSpec {
        /// The method and the path.
        route: String,
    },
    /// A line of the list does not have the permitted form, or it occurs two times.
    BadLine {
        /// The number of the line, from 1.
        line: usize,
        /// The text of the line.
        text: String,
    },
}

/// Finds the routes of the route tables in the text of one spec page.
///
/// # Errors
///
/// Returns a message with the row when the row does not have a known form.
pub fn parse_routes(page: &str) -> Result<Vec<SpecRoute>, String> {
    let milestones = between(page, r#"<p class="eyebrow">"#, "</p>").map(text);
    let later_page =
        milestones.is_some_and(|text| text.contains("milestone ") && !text.contains("milestone 1"));
    let mut routes = Vec::new();
    for table in page.split("<table").skip(1) {
        let table = table.split("</table>").next().unwrap_or(table);
        let head = between(table, "<thead>", "</thead>").unwrap_or_default();
        let head = text(between(head, "<th>", "</th>").unwrap_or_default());
        let prefix = if head.starts_with("Method and path") {
            None
        } else if let Some(prefix) = head.strip_prefix("Path under ") {
            Some(prefix)
        } else if head == "Path" && !later_page {
            return Err(format!("a table of paths has no methods: {}", text(table)));
        } else if head == "Path" {
            // The only exception: a page of a later milestone can name paths with no access.
            continue;
        } else {
            if let Some(row) = table.split("<tr>").find(|row| has_route(row)) {
                let row = row.split("</tr>").next().unwrap_or(row);
                return Err(format!("a table with a route has an unknown head: {row}"));
            }
            continue;
        };
        for row in table.split("<tr>").filter(|row| row.contains("<td")) {
            let row = row.split("</tr>").next().unwrap_or(row);
            let cells: Vec<&str> = row.split("<td").skip(1).collect();
            let found = match prefix {
                Some(prefix) => routes_of_paths(prefix, &cells),
                None => routes_of_cell(cells.first().copied().unwrap_or_default()),
            };
            let found = found
                .filter(|found| !found.is_empty())
                .ok_or_else(|| format!("the row does not have a known form: {row}"))?;
            let later = later_page || is_later(&cells);
            routes.extend(found.into_iter().map(|route| SpecRoute { route, later }));
        }
    }
    Ok(routes)
}

/// The methods that a route can have.
const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

/// The first segments of a full path. A different path in a cell continues the path before it.
const ROOTS: [&str; 3] = ["/v1/", "/oauth2/", "/.well-known/"];

/// The methods in a list with commas, or `None` if a word is not a method.
fn methods(list: &str) -> Option<Vec<&str>> {
    list.split(',')
        .map(|word| METHODS.into_iter().find(|method| *method == word.trim()))
        .collect()
}

/// The routes of a first cell that has the methods and the paths.
///
/// A path with no method has the methods before it, and a method with no path has the path
/// before it. A text in braces is the body of a request. It is not a route.
fn routes_of_cell(cell: &str) -> Option<Vec<String>> {
    let mut found = Vec::new();
    let mut current: (Vec<&str>, String) = (Vec::new(), String::new());
    for code in codes(cell).filter(|code| !code.starts_with('{')) {
        // The path starts at the first `/` or at the sign for the path before it.
        let start = code.find(['/', '\u{2026}']).unwrap_or(code.len());
        let (list, path) = code.split_at(start);
        if !list.is_empty() {
            current.0 = methods(list)?;
        }
        let path = path.strip_suffix("[/\u{2026}]").unwrap_or(path);
        if ROOTS.iter().any(|root| path.starts_with(root)) {
            path.clone_into(&mut current.1);
        } else if !path.is_empty() || list.is_empty() {
            if current.1.is_empty() {
                return None;
            }
            current.1.push_str(path.trim_start_matches('\u{2026}'));
        }
        if current.0.is_empty() || current.1.is_empty() {
            return None;
        }
        found.extend(
            current
                .0
                .iter()
                .map(|method| format!("{method} {}", current.1)),
        );
    }
    Some(found)
}

/// Examines if the first cell of a row has a method and a full path of this service.
fn has_route(row: &str) -> bool {
    let Some(cell) = row.split("<td").nth(1) else {
        return false;
    };
    let cell = cell.split_once('>').map_or(cell, |(_, cell)| cell);
    let cell = cell.split("</td>").next().unwrap_or(cell);
    let is_route = |text: &str| {
        let (list, path) = text.split_at(text.find('/').unwrap_or(text.len()));
        methods(list).is_some() && ROOTS.iter().any(|root| path.starts_with(root))
    };
    // A route can be in a `code` element after other text, or it can have no `code` element.
    codes(cell).any(is_route) || is_route(&text(cell))
}

/// The routes of a row that has the paths in the first cell and the methods in the second.
fn routes_of_paths(prefix: &str, cells: &[&str]) -> Option<Vec<String>> {
    let mut list = text(cells.get(1)?.split_once('>')?.1);
    while let Some((before, (_, after))) = list
        .split_once('(')
        .and_then(|(before, rest)| Some((before, rest.split_once(')')?)))
    {
        list = format!("{before}{after}");
    }
    let methods = methods(&list)?;
    let mut found = Vec::new();
    for path in codes(cells.first()?) {
        if !path.starts_with('/') {
            return None;
        }
        found.extend(
            methods
                .iter()
                .map(|method| format!("{method} {prefix}{path}")),
        );
    }
    Some(found)
}

/// Examines if a row has a mark for a milestone after milestone 1. The mark is in the cell
/// of the route or of the access, or it is the full text of a different cell.
fn is_later(cells: &[&str]) -> bool {
    cells.iter().enumerate().any(|(index, cell)| {
        let cell = text(cell.split_once('>').map_or(*cell, |(_, cell)| cell)).to_lowercase();
        ["2", "3"].into_iter().any(|number| {
            let name = format!("milestone {number}");
            cell == name || cell == format!("m{number}") || (index < 2 && cell.contains(&name))
        })
    })
}

/// The texts in the `code` elements of a cell.
fn codes(cell: &str) -> impl Iterator<Item = &str> {
    cell.split("<code>")
        .skip(1)
        .map(|rest| rest.split("</code>").next().unwrap_or(rest))
}

/// The text of a part of a page, with no markup and no space at its ends.
fn text(markup: &str) -> String {
    let parts = markup.split('<').enumerate().map(|(index, part)| {
        // Each part after the first starts in a tag.
        let tag = index > 0;
        part.split_once('>')
            .filter(|_| tag)
            .map_or(part, |(_, text)| text)
    });
    parts.collect::<String>().trim().to_owned()
}

/// The text between `start` and the next `end`.
fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let rest = text.split_once(start)?.1;
    Some(rest.split_once(end)?.0)
}

/// Compares the routes of the spec with the routes of the code and with the committed list.
///
/// Each line of the list is a method, a path and the reason
/// `not yet implemented: issue <n>`. A line that starts with `#` is a comment.
#[must_use]
pub fn check(spec: &[SpecRoute], code: &[String], list: &str) -> Vec<Problem> {
    let mut problems = Vec::new();
    let mut listed: Vec<String> = Vec::new();
    for (index, line) in list.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match listed_route(line).filter(|route| !listed.contains(route)) {
            Some(route) => listed.push(route),
            None => problems.push(Problem::BadLine {
                line: index + 1,
                text: line.to_owned(),
            }),
        }
    }
    let mut seen: Vec<&SpecRoute> = Vec::new();
    for item in spec {
        if seen.contains(&item) {
            continue;
        }
        seen.push(item);
        let route = item.route.clone();
        match (item.later, code.contains(&route)) {
            (true, true) => problems.push(Problem::LaterInCode { route }),
            (false, false) if !listed.contains(&route) => {
                problems.push(Problem::NotInCode { route });
            }
            _ => {}
        }
    }
    for route in code {
        if !spec.iter().any(|item| item.route == *route) {
            problems.push(Problem::NotInSpec {
                route: route.clone(),
            });
        }
    }
    for route in listed {
        if !seen.iter().any(|item| !item.later && item.route == route) {
            problems.push(Problem::ListedNotInSpec { route });
        } else if code.contains(&route) {
            problems.push(Problem::ListedInCode { route });
        }
    }
    problems
}

/// The route of a line of the list, or `None` if the line does not have the permitted form.
fn listed_route(line: &str) -> Option<String> {
    let (route, issue) = line.split_once(" not yet implemented: issue ")?;
    let (method, path) = route.split_once(' ')?;
    let valid = METHODS.contains(&method) && path.starts_with('/') && !path.contains(' ');
    (valid && issue.parse::<u32>().is_ok()).then(|| route.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A page of milestone 1 with one table: the cells of the head, and the rows.
    fn page(head: &str, rows: &str) -> String {
        format!(
            "<p class=\"eyebrow\">Feature · pqauth-tokens · milestone 1</p>\n<table>\n\
             <thead><tr>{head}</tr></thead>\n<tbody>\n{rows}\n</tbody></table>"
        )
    }

    /// The routes of a table with the head "Method and path", which has no later route.
    fn routes(rows: &str) -> Vec<String> {
        let page = page("<th>Method and path</th><th>Necessary access</th>", rows);
        let routes = parse_routes(&page).unwrap_or_default();
        assert!(routes.iter().all(|route| !route.later), "{routes:?}");
        routes.into_iter().map(|route| route.route).collect()
    }

    fn now(route: &str) -> SpecRoute {
        SpecRoute {
            route: route.to_owned(),
            later: false,
        }
    }

    fn later(route: &str) -> SpecRoute {
        SpecRoute {
            route: route.to_owned(),
            later: true,
        }
    }

    #[test]
    fn qa_15_the_first_cell_of_a_row_gives_the_routes() {
        let rows = "<tr><td><code>GET /v1/jwks</code>, <code>GET /.well-known/jwks.json</code></td><td>none</td></tr>\n\
                    <tr><td><code>DELETE /v1/devices/{id}</code> (<a href=\"x\">X</a>)</td><td>use <code>POST /v1/x</code></td></tr>";
        assert_eq!(
            routes(rows),
            [
                "GET /v1/jwks",
                "GET /.well-known/jwks.json",
                "DELETE /v1/devices/{id}"
            ]
        );
    }

    #[test]
    fn qa_15_the_short_forms_of_a_row_give_full_routes() {
        let row = |cell: &str| routes(&format!("<tr><td>{cell}</td><td>none</td></tr>"));
        assert_eq!(
            row("<code>GET, POST /oauth2/userinfo</code>"),
            ["GET /oauth2/userinfo", "POST /oauth2/userinfo"]
        );
        assert_eq!(
            row("<code>GET /.well-known/a</code>, <code>/.well-known/b</code>"),
            ["GET /.well-known/a", "GET /.well-known/b"]
        );
        assert_eq!(
            row("<code>POST /v1/sign-in/email</code>, <code>/complete</code>"),
            ["POST /v1/sign-in/email", "POST /v1/sign-in/email/complete"]
        );
        assert_eq!(
            row("<code>GET /v1/keys</code>, <code>GET …/{key}</code>, <code>PATCH</code>"),
            ["GET /v1/keys", "GET /v1/keys/{key}", "PATCH /v1/keys/{key}"]
        );
        assert_eq!(
            row("<code>GET /.well-known/resource[/…]</code>"),
            ["GET /.well-known/resource"]
        );
        assert_eq!(
            row("<code>POST /v1/x</code> with <code>{token}</code> or <code>{id, code}</code>"),
            ["POST /v1/x"]
        );
    }

    #[test]
    fn qa_15_a_table_of_paths_takes_the_methods_from_the_second_cell() {
        let page = page(
            "<th>Path under <code>/v1/admin</code></th><th>Methods</th><th>Permission</th>",
            "<tr><td><code>/users</code></td><td>GET (search, filter), POST</td><td></td></tr>\n\
             <tr><td><code>/a</code>, <code>/b</code></td><td>PUT</td><td></td></tr>",
        );
        assert_eq!(
            parse_routes(&page),
            Ok(vec![
                now("GET /v1/admin/users"),
                now("POST /v1/admin/users"),
                now("PUT /v1/admin/a"),
                now("PUT /v1/admin/b"),
            ])
        );
    }

    #[test]
    fn qa_15_a_row_has_its_milestone_in_its_own_mark_only() {
        let head = "<th>Method and path</th><th>Necessary access</th><th>Result</th>";
        let row = |cells: &str| parse_routes(&page(head, &format!("<tr>{cells}</tr>")));
        let marked = [
            "<td><code>GET /v1/x</code> (milestone 2)</td><td>none</td><td></td>",
            "<td><code>GET /v1/x</code></td><td>none (interop feature, milestone 2)</td><td></td>",
            "<td><code>GET /v1/x</code></td><td>none</td><td>Milestone 2</td>",
            "<td><code>GET /v1/x</code></td><td>none</td><td><span class=\"chip later\">M3</span></td>",
        ];
        for cells in marked {
            assert_eq!(row(cells), Ok(vec![later("GET /v1/x")]), "{cells}");
        }
        let not_marked = [
            "<td><code>GET /v1/x</code></td><td>none</td><td>For Apple, in milestone 2.</td>",
            "<td><code>GET /v1/x</code></td><td>none</td><td><span class=\"chip ms\">M1</span></td>",
        ];
        for cells in not_marked {
            assert_eq!(row(cells), Ok(vec![now("GET /v1/x")]), "{cells}");
        }
    }

    #[test]
    fn qa_15_a_page_of_a_later_milestone_marks_each_route() {
        let rows = "<tr><td><code>GET /v1/x</code></td><td>none</td></tr>";
        let page = page("<th>Method and path</th><th>Access</th>", rows);
        for (eyebrow, expected) in [
            ("milestone 2", later("GET /v1/x")),
            ("milestone 3", later("GET /v1/x")),
            ("milestone 1 and 2", now("GET /v1/x")),
        ] {
            let page = page.replace("milestone 1", eyebrow);
            assert_eq!(parse_routes(&page), Ok(vec![expected]), "{eyebrow}");
        }
    }

    #[test]
    fn qa_15_a_table_with_a_different_head_gives_no_route() {
        let rows = "<tr><td><code>POST /send</code></td><td>x</td></tr>";
        assert_eq!(
            parse_routes(&page("<th>Provider</th><th>Request</th>", rows)),
            Ok(Vec::new())
        );
    }

    #[test]
    fn qa_15_a_table_with_an_unknown_head_and_a_route_is_an_error() {
        let rows = "<tr><td>none</td><td></td></tr>\n\
                    <tr><td><code>GET, POST /v1/x</code></td><td></td></tr>";
        for head in ["<th>HTTP method and path</th>", "<th>Path</th>", ""] {
            let error = parse_routes(&page(head, rows)).err().unwrap_or_default();
            assert!(error.contains("GET, POST /v1/x"), "{head}: {error}");
        }
    }

    #[test]
    fn qa_15_a_table_of_paths_on_a_page_of_a_later_milestone_gives_no_route() {
        let rows = "<tr><td><code>POST /v1/x</code></td><td>x</td></tr>";
        let page = page("<th>Path</th><th>Purpose</th>", rows);
        let page = page.replace("milestone 1", "milestone 3");
        assert_eq!(parse_routes(&page), Ok(Vec::new()));
    }

    #[test]
    fn qa_15_a_row_with_an_unknown_form_is_an_error_that_shows_the_row() {
        for cell in [
            "no code",
            "<code>FETCH /v1/x</code>",
            "<code>/complete</code>",
            "<code>PATCH</code>",
            "<code>GET /v1/x</code>, <code>more</code>",
            "<code>GET v1/x</code>",
        ] {
            let rows = format!("<tr><td>{cell}</td><td>none</td></tr>");
            let error = parse_routes(&page("<th>Method and path</th><th>Access</th>", &rows))
                .err()
                .unwrap_or_default();
            assert!(error.contains(cell), "{cell}: {error}");
        }
        let rows = "<tr><td><code>/users</code></td><td>(all)</td></tr>";
        let head = "<th>Path under <code>/v1</code></th><th>Methods</th>";
        assert!(parse_routes(&page(head, rows)).is_err());
        // A table of paths with no methods cannot be compared.
        let rows = "<tr><td><code>/v1/users</code></td><td>Users</td></tr>";
        assert!(parse_routes(&page("<th>Path</th><th>Purpose</th>", rows)).is_err());
    }

    /// The code with these routes.
    fn code(routes: &[&str]) -> Vec<String> {
        routes.iter().map(|route| (*route).to_owned()).collect()
    }

    #[test]
    fn qa_15_the_check_compares_the_routes_in_the_two_directions() {
        let spec = [now("GET /v1/a"), now("GET /v1/b"), now("GET /v1/a")];
        assert_eq!(check(&spec, &code(&["GET /v1/a", "GET /v1/b"]), ""), []);
        assert_eq!(
            check(&spec, &code(&["GET /v1/a", "GET /v1/c"]), ""),
            [
                Problem::NotInCode {
                    route: "GET /v1/b".to_owned()
                },
                Problem::NotInSpec {
                    route: "GET /v1/c".to_owned()
                },
            ]
        );
    }

    #[test]
    fn qa_15_a_mark_for_a_later_milestone_ends_when_the_route_exists() {
        let spec = [later("GET /v1/a")];
        assert_eq!(check(&spec, &[], ""), []);
        assert_eq!(
            check(&spec, &code(&["GET /v1/a"]), ""),
            [Problem::LaterInCode {
                route: "GET /v1/a".to_owned()
            }]
        );
    }

    #[test]
    fn qa_15_a_listed_route_must_not_exist_and_must_be_in_the_spec() {
        let spec = [now("GET /v1/a"), later("GET /v1/b")];
        let line = |route: &str| format!("# A comment.\n\n{route} not yet implemented: issue 43\n");
        assert_eq!(check(&spec, &[], &line("GET /v1/a")), []);
        assert_eq!(
            check(&spec, &code(&["GET /v1/a"]), &line("GET /v1/a")),
            [Problem::ListedInCode {
                route: "GET /v1/a".to_owned()
            }]
        );
        for route in ["GET /v1/b", "GET /v1/c"] {
            assert_eq!(
                check(&spec, &code(&["GET /v1/a"]), &line(route)),
                [Problem::ListedNotInSpec {
                    route: route.to_owned()
                }]
            );
        }
    }

    #[test]
    fn qa_15_a_line_of_the_route_list_must_have_the_reason() {
        let spec = [now("GET /v1/a")];
        let good = "GET /v1/a not yet implemented: issue 43";
        for text in [
            "GET /v1/a",
            "GET /v1/a later",
            "GET /v1/a not yet implemented: issue x",
            "/v1/a not yet implemented: issue 43",
            good,
        ] {
            assert_eq!(
                check(&spec, &[], &format!("{good}\n{text}")),
                [Problem::BadLine {
                    line: 2,
                    text: text.to_owned()
                }],
                "{text}"
            );
        }
    }
}
