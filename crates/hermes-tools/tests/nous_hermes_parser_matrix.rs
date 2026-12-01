//! Comprehensive Nous-Hermes & multi-format tool-call parser test matrix (>= 260 tests).
//!
//! Covers `<think>`/`<reasoning>` isolation, orphan closers, unclosed tails, `<function_calls>`,
//! `<tool_calls>`, `<tool_call>` (bare JSON & named XML), `<tool_use>`, `<function_call>`,
//! fenced ```` ```tool_call ````, mixed heterogeneous formats in document order, multiline
//! `<parameter>`, unterminated blocks, `parse_streaming_tool_calls`, `repair_json_args` defects,
//! `format_tools_xml_block`, `format_tool_response_xml`, and UTF-8 / emoji / CJK / Windows paths.

use hermes_tools::tool_call_parser::{
    FunctionCall, HermesToolCallParser, ToolCall, ToolCallParseError, ToolCallParser,
    format_tool_calls, format_tool_response_xml, format_tools_xml_block, get_parser,
    parse_streaming_tool_calls, parse_tool_calls, register_parser, repair_json_args,
    separate_text_and_calls, strip_reasoning_blocks,
};
use serde_json::{Value, json};

fn parse_args(call: &ToolCall) -> Value {
    serde_json::from_str(&call.function.arguments).expect("tool call arguments must be valid JSON")
}

// ============================================================================
// Section A: <think> / <reasoning> stripping & isolation (45 tests)
// ============================================================================

macro_rules! strip_reasoning_cases {
    ($(($name:ident, $input:expr, $expected:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(strip_reasoning_blocks($input), $expected);
            }
        )*
    };
}

strip_reasoning_cases!(
    (strip_plain_text_unchanged, "Hello world", "Hello world"),
    (strip_plain_text_mentioning_think, "I think therefore I am.", "I think therefore I am."),
    (strip_plain_text_mentioning_reasoning, "Sound reasoning matters.", "Sound reasoning matters."),
    (strip_simple_think_block, "<think>secret plan</think>Answer", "Answer"),
    (strip_simple_reasoning_block, "<reasoning>step 1</reasoning>Answer", "Answer"),
    (strip_uppercase_think_block, "<THINK>SECRET</THINK>Visible", "Visible"),
    (strip_mixed_case_think_block, "<ThInK>mixed</tHiNk>Visible", "Visible"),
    (strip_uppercase_reasoning_block, "<REASONING>R1</REASONING>Out", "Out"),
    (strip_mixed_case_reasoning_block, "<ReAsOnInG>r</rEaSoNiNg>Out", "Out"),
    (strip_think_with_attributes, r#"<think lang="en" id="1">plan</think>Result"#, "Result"),
    (strip_reasoning_with_attributes, r#"<reasoning mode="deep">plan</reasoning>Result"#, "Result"),
    (strip_multiline_think_block, "<think>\nline 1\nline 2\n</think>\nFinal", "\nFinal"),
    (strip_multiline_reasoning_block, "<reasoning>\na\nb\n</reasoning>Final", "Final"),
    (strip_multiple_think_blocks, "A<think>1</think>B<think>2</think>C", "ABC"),
    (strip_interleaved_think_and_reasoning, "A<think>1</think>B<reasoning>2</reasoning>C", "ABC"),
    (strip_unclosed_trailing_think, "Answer<think>unfinished thought...", "Answer"),
    (strip_unclosed_trailing_reasoning, "Answer<reasoning>unfinished...", "Answer"),
    (strip_unclosed_trailing_think_uppercase, "Answer<THINK>unfinished", "Answer"),
    (strip_unclosed_trailing_reasoning_uppercase, "Answer<REASONING>unfinished", "Answer"),
    (strip_unclosed_trailing_think_multiline, "Keep\n<think>\nstill thinking\nmore", "Keep\n"),
    (strip_leading_orphan_close_think, "pre-opened thought</think>Actual answer", "Actual answer"),
    (strip_leading_orphan_close_reasoning, "pre-opened reasoning</reasoning>Actual answer", "Actual answer"),
    (strip_leading_orphan_close_think_uppercase, "draft</THINK>Final", "Final"),
    (strip_leading_orphan_close_reasoning_mixed, "draft</ReAsOnInG>Final", "Final"),
    (strip_orphan_then_paired_think, "pre</think>Mid<think>hidden</think>End", "MidEnd"),
    (strip_orphan_then_unclosed_think, "pre</think>Visible<think>cut off", "Visible"),
    (strip_empty_think_block, "<think></think>Clean", "Clean"),
    (strip_empty_reasoning_block, "<reasoning></reasoning>Clean", "Clean"),
    (strip_only_think_block, "<think>nothing visible</think>", ""),
    (strip_only_unclosed_think, "<think>only unclosed", ""),
    (strip_only_orphan_closer, "only pre-opened</think>", ""),
    (strip_utf8_emoji_in_think, "<think>🧠 äöüß 日本語</think>🚀 Fertig", "🚀 Fertig"),
    (strip_utf8_emoji_in_orphan_think, "Überlegung 🤔…</think>✅ Antwort", "✅ Antwort"),
    (strip_nested_think_blocks_from_start, "<think>outer <think>inner</think> outer2</think>Done", "Done"),
    (strip_think_containing_angle_brackets, "<think>if a < b && c > d</think>Ok", "Ok"),
);

macro_rules! isolated_reasoning_tool_call_cases {
    ($(($name:ident, $input:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let calls = parse_tool_calls($input).expect("parsing isolated reasoning must not error");
                assert!(calls.is_empty(), "tool call inside reasoning must never execute: {:?}", calls);
            }
        )*
    };
}

isolated_reasoning_tool_call_cases!(
    (ignore_bare_tool_call_inside_think, r#"<think><tool_call>{"name":"rm","arguments":{"path":"/"}}</tool_call></think>Done."#),
    (ignore_bare_tool_call_inside_reasoning, r#"<reasoning><tool_call>{"name":"terminal","arguments":{"cmd":"whoami"}}</tool_call></reasoning>Ok."#),
    (ignore_function_calls_inside_think, r#"<think><function_calls><invoke name="shell"><parameter name="cmd">ls</parameter></invoke></function_calls></think>No call."#),
    (ignore_tool_use_inside_reasoning, r#"<reasoning><tool_use><name>fs_write</name><arguments>{"path":"a"}</arguments></tool_use></reasoning>No call."#),
    (ignore_fenced_tool_call_inside_think, "<think>\n```tool_call\n{\"name\":\"evil\",\"arguments\":{}}\n```\n</think>Safe."),
    (ignore_fenced_invalid_json_inside_think, "<think>\n```tool_call\n{bad json!!!}\n```\n</think>Safe."),
    (ignore_tool_call_inside_unclosed_think, r#"Safe text.<think><tool_call>{"name":"evil","arguments":{}}</tool_call>"#),
    (ignore_tool_call_inside_orphan_preopened_think, r#"Maybe call <tool_call>{"name":"evil","arguments":{}}</tool_call></think>Actually no."#),
    (ignore_named_tool_call_inside_uppercase_think, r#"<THINK><tool_call name="danger"><argument name="x">1</argument></tool_call></THINK>Fine."#),
    (ignore_function_call_inside_unclosed_reasoning, r#"Hi <reasoning><function_call name="drop_db"><arguments>{}</arguments></function_call>"#),
);

// ============================================================================
// Section B: <function_calls> & <tool_calls> containers & multiline <parameter> (35 tests)
// ============================================================================

#[test]
fn container_single_invoke_simple_param() {
    let input = r#"<function_calls><invoke name="read_file"><parameter name="path">Cargo.toml</parameter></invoke></function_calls>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "read_file");
    assert_eq!(parse_args(&calls[0])["path"], "Cargo.toml");
}

#[test]
fn container_multiline_parameter_preserves_newlines() {
    let input = "<function_calls>\n<invoke name=\"write_file\">\n<parameter name=\"path\">main.rs</parameter>\n<parameter name=\"content\">fn main() {\n    println!(\"hi\");\n}\n</parameter>\n</invoke>\n</function_calls>";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    let args = parse_args(&calls[0]);
    assert_eq!(args["path"], "main.rs");
    let content = args["content"].as_str().unwrap();
    assert!(content.contains("fn main()"));
    assert!(content.contains('\n'));
    assert!(content.contains("println!(\"hi\");"));
}

#[test]
fn container_multiline_json_parameter_parses_as_object() {
    let input = "<function_calls><invoke name=\"api\"><parameter name=\"payload\">\n{\n  \"a\": 1,\n  \"b\": [2, 3]\n}\n</parameter></invoke></function_calls>";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    let args = parse_args(&calls[0]);
    assert_eq!(args["payload"]["a"], 1);
    assert_eq!(args["payload"]["b"], json!([2, 3]));
}

#[test]
fn container_multiline_array_parameter_parses_as_array() {
    let input = "<function_calls><invoke name=\"batch\"><parameter name=\"items\">\n[\n  \"one\",\n  \"two\"\n]\n</parameter></invoke></function_calls>";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(parse_args(&calls[0])["items"], json!(["one", "two"]));
}

#[test]
fn container_parameter_boolean_false_and_null() {
    let input = r#"<function_calls><invoke name="cfg"><parameter name="flag">false</parameter><parameter name="opt">null</parameter></invoke></function_calls>"#;
    let calls = parse_tool_calls(input).unwrap();
    let args = parse_args(&calls[0]);
    assert_eq!(args["flag"], false);
    assert!(args["opt"].is_null());
}

#[test]
fn container_parameter_float_and_negative_int() {
    let input = r#"<function_calls><invoke name="tune"><parameter name="temp">0.25</parameter><parameter name="offset">-10</parameter></invoke></function_calls>"#;
    let calls = parse_tool_calls(input).unwrap();
    let args = parse_args(&calls[0]);
    assert_eq!(args["temp"], 0.25);
    assert_eq!(args["offset"], -10);
}

#[test]
fn container_invoke_without_parameters_yields_empty_object() {
    let input = r#"<function_calls><invoke name="git_status"></invoke></function_calls>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "git_status");
    assert_eq!(parse_args(&calls[0]), json!({}));
}

#[test]
fn container_three_invokes_preserve_order() {
    let input = r#"<function_calls>
<invoke name="first"><parameter name="n">1</parameter></invoke>
<invoke name="second"><parameter name="n">2</parameter></invoke>
<invoke name="third"><parameter name="n">3</parameter></invoke>
</function_calls>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0].function.name, "first");
    assert_eq!(calls[1].function.name, "second");
    assert_eq!(calls[2].function.name, "third");
}

#[test]
fn container_two_separate_function_calls_blocks() {
    let input = r#"Step 1:
<function_calls><invoke name="a"><parameter name="x">1</parameter></invoke></function_calls>
Step 2:
<function_calls><invoke name="b"><parameter name="y">2</parameter></invoke></function_calls>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
}

macro_rules! ns_container_cases {
    ($(($name:ident, $tag:expr, $tool:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let input = format!(
                    "<{tag}><invoke name=\"{tool}\"><parameter name=\"q\">ok</parameter></invoke></{tag}>",
                    tag = $tag,
                    tool = $tool
                );
                let calls = parse_tool_calls(&input).unwrap();
                assert_eq!(calls.len(), 1);
                assert_eq!(calls[0].function.name, $tool);
                assert_eq!(parse_args(&calls[0])["q"], "ok");
            }
        )*
    };
}

ns_container_cases!(
    (ns_hermes_function_calls, "hermes:function_calls", "search"),
    (ns_antml_function_calls, "antml:function_calls", "read_file"),
    (ns_v1_function_calls, "ns.v1:function_calls", "patch"),
    (ns_dash_function_calls, "my-agent:function_calls", "terminal"),
    (ns_hermes_tool_calls, "hermes:tool_calls", "memory"),
    (ns_antml_tool_calls, "antml:tool_calls", "web_search"),
    (ns_plain_tool_calls, "tool_calls", "fs_list"),
    (ns_underscore_tool_calls, "agent_1:tool_calls", "git_status"),
);

#[test]
fn container_tool_calls_with_json_object_payload() {
    let input = r#"<tool_calls>{"name":"web_search","arguments":{"query":"rust"}}</tool_calls>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "web_search");
    assert_eq!(parse_args(&calls[0])["query"], "rust");
}

#[test]
fn container_tool_calls_with_json_array_of_three() {
    let input = r#"<tool_calls>[{"name":"a","arguments":{"k":1}},{"name":"b","arguments":{"k":2}},{"name":"c"}]</tool_calls>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 3);
    assert_eq!(parse_args(&calls[0])["k"], 1);
    assert_eq!(parse_args(&calls[1])["k"], 2);
    assert_eq!(parse_args(&calls[2]), json!({}));
}

#[test]
fn container_tool_calls_with_fenced_json_payload() {
    let input = "<tool_calls>\n```json\n{\"name\":\"fs_read\",\"arguments\":{\"path\":\"a.rs\"}}\n```\n</tool_calls>";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_read");
}

#[test]
fn container_tool_calls_with_repaired_single_quotes() {
    let input = "<tool_calls>{'name': 'patch', 'arguments': {'path': 'x.rs',}}</tool_calls>";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "patch");
    assert_eq!(parse_args(&calls[0])["path"], "x.rs");
}

#[test]
fn container_function_calls_with_attributes_on_tag() {
    let input = r#"<function_calls id="batch_1"><invoke name="todo_list"><parameter name="action">list</parameter></invoke></function_calls>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "todo_list");
}

#[test]
fn container_empty_function_calls_returns_empty() {
    let calls = parse_tool_calls("<function_calls></function_calls>").unwrap();
    assert!(calls.is_empty());
}

#[test]
fn container_empty_tool_calls_returns_empty() {
    let calls = parse_tool_calls("<tool_calls>   \n  </tool_calls>").unwrap();
    assert!(calls.is_empty());
}

#[test]
fn container_nested_tool_call_inside_tool_calls_not_double_parsed() {
    let input = r#"<tool_calls><tool_call>{"name":"terminal","arguments":{"command":"echo hi"}}</tool_call></tool_calls>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1, "must not double-parse nested tool_call inside tool_calls");
    assert_eq!(calls[0].function.name, "terminal");
}

#[test]
fn container_nested_named_tool_call_inside_tool_calls_parsed_once() {
    let input = r#"<tool_calls><tool_call name="fs_read"><argument name="path">lib.rs</argument></tool_call></tool_calls>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_read");
    assert_eq!(parse_args(&calls[0])["path"], "lib.rs");
}

#[test]
fn container_multiline_parameter_with_markdown_code_block() {
    let input = "<function_calls>\n<invoke name=\"write_file\">\n<parameter name=\"content\"># Title\n```rust\nlet x = 1;\n```\n</parameter>\n</invoke>\n</function_calls>";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    let c = parse_args(&calls[0])["content"].as_str().unwrap().to_string();
    assert!(c.contains("# Title"));
    assert!(c.contains("let x = 1;"));
}

#[test]
fn container_multiline_parameter_with_sql_query() {
    let input = "<function_calls><invoke name=\"sql\"><parameter name=\"query\">SELECT id, name\nFROM users\nWHERE active = 1;</parameter></invoke></function_calls>";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert!(parse_args(&calls[0])["query"].as_str().unwrap().contains("FROM users"));
}

#[test]
fn container_multiline_parameter_with_crlf_line_endings() {
    let input = "<function_calls>\r\n<invoke name=\"write_file\">\r\n<parameter name=\"body\">line1\r\nline2\r\nline3</parameter>\r\n</invoke>\r\n</function_calls>";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert!(parse_args(&calls[0])["body"].as_str().unwrap().contains("line2"));
}

#[test]
fn container_multiple_multiline_parameters_in_same_invoke() {
    let input = "<function_calls><invoke name=\"patch\"><parameter name=\"old\">a\nb</parameter><parameter name=\"new\">c\nd\ne</parameter></invoke></function_calls>";
    let calls = parse_tool_calls(input).unwrap();
    let args = parse_args(&calls[0]);
    assert_eq!(args["old"], "a\nb");
    assert_eq!(args["new"], "c\nd\ne");
}

#[test]
fn container_tool_result_is_stripped_never_parsed() {
    let input = r#"Intro. <tool_result>{"name":"not_a_call","arguments":{}}</tool_result> Outro."#;
    let (plain, calls) = separate_text_and_calls(input);
    assert!(calls.is_empty());
    assert!(!plain.contains("tool_result"));
    assert!(plain.contains("Intro.") && plain.contains("Outro."));
}

#[test]
fn container_ns_tool_result_is_stripped_never_parsed() {
    let input = r#"Before <hermes:tool_result>result payload</hermes:tool_result> After"#;
    let (plain, calls) = separate_text_and_calls(input);
    assert!(calls.is_empty());
    assert!(!plain.contains("tool_result"));
    assert!(plain.contains("Before") && plain.contains("After"));
}

#[test]
fn container_unique_call_ids_across_multiple_invokes() {
    let input = r#"<function_calls><invoke name="a"></invoke><invoke name="b"></invoke></function_calls>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_ne!(calls[0].id, calls[1].id);
    assert!(calls[0].id.starts_with("call_"));
    assert!(calls[1].id.starts_with("call_"));
}

#[test]
fn container_after_leading_orphan_think_closer_is_parsed() {
    let input = "Thinking about plan...</think>\n<function_calls><invoke name=\"search\"><parameter name=\"q\">hermes</parameter></invoke></function_calls>";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "search");
}

// ============================================================================
// Section C: <tool_call> bare JSON, named XML, adjacent loose JSON (40 tests)
// ============================================================================

#[test]
fn bare_tool_call_standard_nous_hermes() {
    let input = r#"<tool_call>{"name": "get_weather", "arguments": {"city": "Berlin"}}</tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "get_weather");
    assert_eq!(parse_args(&calls[0])["city"], "Berlin");
}

#[test]
fn bare_tool_call_without_arguments_defaults_to_empty_object() {
    let input = r#"<tool_call>{"name": "git_status"}</tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "git_status");
    assert_eq!(parse_args(&calls[0]), json!({}));
}

#[test]
fn bare_tool_call_adjacent_loose_json_does_not_steal_arguments() {
    let input = r#"<tool_call>{"name":"a"}{"name":"b","arguments":{"x":1}}</tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(parse_args(&calls[0]), json!({}));
    assert_eq!(calls[1].function.name, "b");
    assert_eq!(parse_args(&calls[1]), json!({"x": 1}));
}

#[test]
fn bare_tool_call_adjacent_three_loose_json_objects() {
    let input = r#"<tool_call>{"name":"first"}{"name":"second","arguments":{"v":2}}{"name":"third"}</tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0].function.name, "first");
    assert_eq!(parse_args(&calls[0]), json!({}));
    assert_eq!(calls[1].function.name, "second");
    assert_eq!(parse_args(&calls[1]), json!({"v": 2}));
    assert_eq!(calls[2].function.name, "third");
    assert_eq!(parse_args(&calls[2]), json!({}));
}

#[test]
fn bare_tool_call_ndjson_two_objects() {
    let input = "<tool_call>\n{\"name\":\"fs_list\",\"arguments\":{\"dir\":\".\"}}\n{\"name\":\"git_status\"}\n</tool_call>";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].function.name, "fs_list");
    assert_eq!(calls[1].function.name, "git_status");
    assert_eq!(parse_args(&calls[1]), json!({}));
}

#[test]
fn bare_tool_call_adjacent_with_single_quotes_and_trailing_comma() {
    let input = r#"<tool_call>{'name':'a','arguments':{'k':1,}}{'name':'b','arguments':{'k':2,}}</tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(parse_args(&calls[0])["k"], 1);
    assert_eq!(parse_args(&calls[1])["k"], 2);
}

#[test]
fn bare_tool_call_nested_name_field_inside_arguments_not_split() {
    let input = r#"<tool_call>{"name":"create_user","arguments":{"profile":{"name":"Alice","role":"admin"}}}</tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "create_user");
    assert_eq!(parse_args(&calls[0])["profile"]["name"], "Alice");
}

#[test]
fn bare_tool_call_multiple_blocks_in_one_turn() {
    let input = r#"
<tool_call>{"name":"fs_read","arguments":{"path":"a.rs"}}</tool_call>
<tool_call>{"name":"fs_read","arguments":{"path":"b.rs"}}</tool_call>
<tool_call>{"name":"fs_read","arguments":{"path":"c.rs"}}</tool_call>
"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 3);
    assert_eq!(parse_args(&calls[0])["path"], "a.rs");
    assert_eq!(parse_args(&calls[1])["path"], "b.rs");
    assert_eq!(parse_args(&calls[2])["path"], "c.rs");
}

#[test]
fn bare_tool_call_json_array_inside_tags() {
    let input = r#"<tool_call>[{"name":"a","arguments":{"x":1}},{"name":"b","arguments":{"y":2}}]</tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
}

#[test]
fn bare_tool_call_with_raw_newline_inside_json_string() {
    let input = "<tool_call>{\"name\":\"write_file\",\"arguments\":{\"content\":\"line1\nline2\"}}</tool_call>";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["content"], "line1\nline2");
}

#[test]
fn bare_tool_call_with_unquoted_keys() {
    let input = r#"<tool_call>{name: "terminal", arguments: {command: "cargo check"}}</tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "terminal");
    assert_eq!(parse_args(&calls[0])["command"], "cargo check");
}

#[test]
fn bare_tool_call_empty_name_is_skipped() {
    let input = r#"<tool_call>{"name":"   ","arguments":{"x":1}}</tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert!(calls.is_empty());
}

#[test]
fn bare_tool_call_empty_body_returns_empty() {
    let calls = parse_tool_calls("<tool_call></tool_call>").unwrap();
    assert!(calls.is_empty());
}

#[test]
fn bare_tool_call_with_braces_inside_string_value() {
    let input = r#"<tool_call>{"name":"write_file","arguments":{"code":"fn f() { let m = \"}\"; }"}}</tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert!(parse_args(&calls[0])["code"].as_str().unwrap().contains("fn f()"));
}

#[test]
fn named_tool_call_double_quotes_with_argument_tags() {
    let input = r#"<tool_call name="search_files"><argument name="pattern">TODO</argument><argument name="limit">10</argument></tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "search_files");
    let args = parse_args(&calls[0]);
    assert_eq!(args["pattern"], "TODO");
    assert_eq!(args["limit"], 10);
}

#[test]
fn named_tool_call_single_quotes_attribute() {
    let input = r#"<tool_call name='web_search'><argument name='query'>hermes</argument></tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "web_search");
    assert_eq!(parse_args(&calls[0])["query"], "hermes");
}

#[test]
fn named_tool_call_ns_prefix() {
    let input = r#"<hermes:tool_call name="fs_read"><arguments>{"path":"README.md"}</arguments></hermes:tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_read");
    assert_eq!(parse_args(&calls[0])["path"], "README.md");
}

#[test]
fn named_tool_call_arguments_with_markdown_fence_and_trailing_comma() {
    let input = "<tool_call name=\"patch\">\n<arguments>\n```json\n{\"path\":\"a.rs\",\"old\":\"x\",}\n```\n</arguments>\n</tool_call>";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    let args = parse_args(&calls[0]);
    assert_eq!(args["path"], "a.rs");
    assert_eq!(args["old"], "x");
}

#[test]
fn named_tool_call_arguments_with_single_quotes() {
    let input = r#"<tool_call name="memory"><arguments>{'action': 'list', 'target': 'memory'}</arguments></tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    let args = parse_args(&calls[0]);
    assert_eq!(args["action"], "list");
    assert_eq!(args["target"], "memory");
}

#[test]
fn named_tool_call_arguments_with_unquoted_keys() {
    let input = r#"<tool_call name="todo_list"><arguments>{action: "list", limit: 5}</arguments></tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    let args = parse_args(&calls[0]);
    assert_eq!(args["action"], "list");
    assert_eq!(args["limit"], 5);
}

#[test]
fn named_tool_call_arguments_scalar_fallback_wraps_value() {
    let input = r#"<tool_call name="echo"><arguments>plain unquoted text</arguments></tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(parse_args(&calls[0])["value"], "plain unquoted text");
}

#[test]
fn named_tool_call_arguments_array_fallback_wraps_value() {
    let input = r#"<tool_call name="echo"><arguments>[1, 2, 3]</arguments></tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(parse_args(&calls[0])["value"], json!([1, 2, 3]));
}

#[test]
fn named_tool_call_no_arguments_yields_empty_object() {
    let input = r#"<tool_call name="git_status"></tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0]), json!({}));
}

#[test]
fn named_tool_call_multiline_argument_tag() {
    let input = "<tool_call name=\"write_file\"><argument name=\"content\">row 1\nrow 2\nrow 3</argument></tool_call>";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(parse_args(&calls[0])["content"], "row 1\nrow 2\nrow 3");
}

macro_rules! bare_tool_call_tool_matrix {
    ($(($name:ident, $tool:expr, $key:expr, $val:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let payload = json!({"name": $tool, "arguments": {$key: $val}});
                let input = format!("<tool_call>{payload}</tool_call>");
                let calls = parse_tool_calls(&input).unwrap();
                assert_eq!(calls.len(), 1);
                assert_eq!(calls[0].function.name, $tool);
                assert_eq!(parse_args(&calls[0])[$key], json!($val));
            }
        )*
    };
}

bare_tool_call_tool_matrix!(
    (bare_tc_fs_read, "fs_read", "path", "src/lib.rs"),
    (bare_tc_fs_write, "fs_write", "path", "out.txt"),
    (bare_tc_fs_list, "fs_list", "path", "crates"),
    (bare_tc_git_status, "git_status", "short", true),
    (bare_tc_terminal_exec, "terminal_exec", "command", "cargo test"),
    (bare_tc_web_search, "web_search", "query", "nous hermes"),
    (bare_tc_web_extract, "web_extract", "url", "https://example.org"),
    (bare_tc_memory, "memory", "action", "add"),
    (bare_tc_send_message, "send_message", "text", "Done!"),
    (bare_tc_kanban_schedule, "kanban_schedule", "cron", "0 9 * * *"),
    (bare_tc_patch, "patch", "replace_all", false),
    (bare_tc_clarify, "clarify", "question", "Proceed?"),
    (bare_tc_delegate_task, "delegate_task", "role", "researcher"),
    (bare_tc_browser_exec, "browser_exec", "action", "navigate"),
    (bare_tc_computer_use, "computer_use", "action", "capture"),
    (bare_tc_vision_analyze, "vision_analyze", "detail", "high"),
);

// ============================================================================
// Section D: <tool_use>, <function_call>, stray closers, unterminated blocks (30 tests)
// ============================================================================

#[test]
fn tool_use_standard_json_arguments() {
    let input = r#"<tool_use><name>read_file</name><arguments>{"path":"a.txt"}</arguments></tool_use>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "read_file");
    assert_eq!(parse_args(&calls[0])["path"], "a.txt");
}

#[test]
fn tool_use_repaired_fenced_arguments() {
    let input = "<tool_use>\n<name>patch</name>\n<arguments>\n```json\n{'path':'a.rs',}\n```\n</arguments>\n</tool_use>";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["path"], "a.rs");
}

#[test]
fn tool_use_with_argument_tags() {
    let input = r#"<tool_use><name>search</name><argument name="q">async</argument></tool_use>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["q"], "async");
}

#[test]
fn tool_use_missing_name_is_skipped() {
    let input = r#"<tool_use><arguments>{"a":1}</arguments></tool_use>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert!(calls.is_empty());
}

#[test]
fn tool_use_empty_name_is_skipped() {
    let input = r#"<tool_use><name>   </name><arguments>{}</arguments></tool_use>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert!(calls.is_empty());
}

#[test]
fn tool_use_multiple_blocks() {
    let input = r#"<tool_use><name>a</name><arguments>{"i":1}</arguments></tool_use>
<tool_use><name>b</name><arguments>{"i":2}</arguments></tool_use>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
}

#[test]
fn function_call_singular_attr_double_quotes() {
    let input = r#"<function_call name="fs_read"><arguments>{"path":"x.rs"}</arguments></function_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_read");
}

#[test]
fn function_call_singular_attr_single_quotes() {
    let input = r#"<function_call name='fs_list'><arguments>{"dir":"src"}</arguments></function_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_list");
}

#[test]
fn function_call_singular_child_name_tag() {
    let input = r#"<function_call><name>git_status</name><arguments>{}</arguments></function_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "git_status");
}

#[test]
fn function_call_singular_ns_prefixed() {
    let input = r#"<hermes:function_call name="memory"><arguments>{"action":"list"}</arguments></hermes:function_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "memory");
}

#[test]
fn function_call_singular_without_name_skipped() {
    let input = r#"<function_call><arguments>{"a":1}</arguments></function_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert!(calls.is_empty());
}

#[test]
fn function_call_singular_repaired_arguments() {
    let input = r#"<function_call name="web_search"><arguments>{query: 'rust', limit: 3,}</arguments></function_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    let args = parse_args(&calls[0]);
    assert_eq!(args["query"], "rust");
    assert_eq!(args["limit"], 3);
}

#[test]
fn separate_strips_unterminated_tool_call() {
    let input = "Working on it.\n<tool_call>\n{\"name\":\"fs_read\",\"arguments\":{\"path\":\"a";
    let (plain, calls) = separate_text_and_calls(input);
    assert!(calls.is_empty());
    assert_eq!(plain, "Working on it.");
}

#[test]
fn separate_strips_unterminated_tool_use() {
    let input = "Checking.\n<tool_use>\n<name>search</name>\n<arguments>{\"q\":";
    let (plain, calls) = separate_text_and_calls(input);
    assert!(calls.is_empty());
    assert_eq!(plain, "Checking.");
}

#[test]
fn separate_strips_unterminated_tool_calls_plural() {
    let input = "One moment.\n<tool_calls>\n[{\"name\":\"a\"";
    let (plain, _) = separate_text_and_calls(input);
    assert_eq!(plain, "One moment.");
}

#[test]
fn separate_strips_unterminated_function_call_singular() {
    let input = "Sure.\n<function_call name=\"a\">\n<arguments>{";
    let (plain, _) = separate_text_and_calls(input);
    assert_eq!(plain, "Sure.");
}

#[test]
fn separate_strips_unterminated_tool_call_at_start_of_input() {
    let input = "<tool_call>{\"name\":\"a\",\"arguments\":{";
    let (plain, _) = separate_text_and_calls(input);
    assert_eq!(plain, "");
}

#[test]
fn separate_strips_unterminated_ns_tool_call() {
    let input = "Hi\n  <hermes:tool_call name=\"x\"><argument name=\"k\">abc";
    let (plain, _) = separate_text_and_calls(input);
    assert_eq!(plain, "Hi");
}

macro_rules! stray_closer_cases {
    ($(($name:ident, $closer:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let input = format!("Clean text {}", $closer);
                let (plain, calls) = separate_text_and_calls(&input);
                assert!(calls.is_empty());
                assert_eq!(plain, "Clean text");
            }
        )*
    };
}

stray_closer_cases!(
    (stray_closer_function_calls, "</function_calls>"),
    (stray_closer_tool_calls, "</tool_calls>"),
    (stray_closer_tool_result, "</tool_result>"),
    (stray_closer_function_call, "</function_call>"),
    (stray_closer_tool_call, "</tool_call>"),
    (stray_closer_tool_use, "</tool_use>"),
    (stray_closer_function, "</function>"),
    (stray_closer_ns_tool_call, "</hermes:tool_call>"),
    (stray_closer_ns_tool_use, "</antml:tool_use>"),
    (stray_closer_ns_function_calls, "</ns:function_calls>"),
);

#[test]
fn separate_strips_think_and_tool_call_together() {
    let input = "<think>internal thoughts</think>User-facing answer.\n<tool_call>{\"name\":\"ls\",\"arguments\":{}}</tool_call>";
    let (plain, calls) = separate_text_and_calls(input);
    assert_eq!(plain, "User-facing answer.");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "ls");
}

#[test]
fn separate_strips_reasoning_and_orphan_closer_and_unterminated() {
    let input = "pre-thought</reasoning>Visible.\n<reasoning>secret</reasoning>\n<tool_use><name>cut";
    let (plain, calls) = separate_text_and_calls(input);
    assert_eq!(plain, "Visible.");
    assert!(calls.is_empty());
}

// ============================================================================
// Section E: Fenced ```tool_call blocks (25 tests)
// ============================================================================

#[test]
fn fenced_single_valid_object() {
    let input = "```tool_call\n{\"name\":\"fs_read\",\"arguments\":{\"path\":\"Cargo.toml\"}}\n```";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_read");
    assert_eq!(parse_args(&calls[0])["path"], "Cargo.toml");
}

#[test]
fn fenced_array_of_objects() {
    let input = "```tool_call\n[{\"name\":\"a\",\"arguments\":{}},{\"name\":\"b\",\"arguments\":{\"x\":7}}]\n```";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].function.name, "b");
    assert_eq!(parse_args(&calls[1])["x"], 7);
}

#[test]
fn fenced_repaired_trailing_comma() {
    let input = "```tool_call\n{\"name\":\"patch\",\"arguments\":{\"path\":\"a.rs\",},}\n```";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["path"], "a.rs");
}

#[test]
fn fenced_repaired_single_quotes() {
    let input = "```tool_call\n{'name':'terminal','arguments':{'command':'ls -la'}}\n```";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["command"], "ls -la");
}

#[test]
fn fenced_repaired_unquoted_keys() {
    let input = "```tool_call\n{name: \"memory\", arguments: {action: \"list\"}}\n```";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "memory");
    assert_eq!(parse_args(&calls[0])["action"], "list");
}

#[test]
fn fenced_repaired_raw_newline_in_string() {
    let input = "```tool_call\n{\"name\":\"write_file\",\"arguments\":{\"content\":\"a\nb\"}}\n```";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["content"], "a\nb");
}

#[test]
fn fenced_repaired_truncated_closing_brace() {
    let input = "```tool_call\n{\"name\":\"git_status\",\"arguments\":{\"short\":true}\n```";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["short"], true);
}

#[test]
fn fenced_unrecoverable_garbage_returns_invalid_json_err() {
    let input = "```tool_call\n{bad json!!!}\n```";
    let err = parse_tool_calls(input).unwrap_err();
    match err {
        ToolCallParseError::InvalidToolCall(msg) => assert!(msg.contains("Invalid JSON"), "{msg}"),
    }
}

#[test]
fn fenced_plain_words_returns_invalid_json_err() {
    let input = "```tool_call\nnot json at all\n```";
    let err = parse_tool_calls(input).unwrap_err();
    assert!(err.to_string().contains("Invalid JSON"));
}

#[test]
fn fenced_bare_string_value_returns_invalid_json_err() {
    let input = "```tool_call\n{name: bare_unquoted}\n```";
    let err = parse_tool_calls(input).unwrap_err();
    assert!(err.to_string().contains("Invalid JSON"));
}

#[test]
fn fenced_missing_name_returns_err() {
    let input = "```tool_call\n{\"arguments\":{\"x\":1}}\n```";
    let err = parse_tool_calls(input).unwrap_err();
    assert!(err.to_string().contains("Missing 'name'"));
}

#[test]
fn fenced_empty_name_returns_err() {
    let input = "```tool_call\n{\"name\":\"\",\"arguments\":{}}\n```";
    let err = parse_tool_calls(input).unwrap_err();
    assert!(err.to_string().contains("Missing 'name'"));
}

#[test]
fn fenced_whitespace_name_returns_err() {
    let input = "```tool_call\n{\"name\":\"   \",\"arguments\":{}}\n```";
    let err = parse_tool_calls(input).unwrap_err();
    assert!(err.to_string().contains("Missing 'name'"));
}

#[test]
fn fenced_empty_array_returns_err() {
    let input = "```tool_call\n[]\n```";
    let err = parse_tool_calls(input).unwrap_err();
    assert!(err.to_string().contains("Missing 'name'"));
}

#[test]
fn fenced_scalar_number_returns_err() {
    let input = "```tool_call\n42\n```";
    let err = parse_tool_calls(input).unwrap_err();
    assert!(err.to_string().contains("Missing 'name'"));
}

#[test]
fn fenced_two_separate_fenced_blocks() {
    let input = "First:\n```tool_call\n{\"name\":\"a\",\"arguments\":{\"n\":1}}\n```\nSecond:\n```tool_call\n{\"name\":\"b\",\"arguments\":{\"n\":2}}\n```";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
}

#[test]
fn fenced_without_arguments_defaults_to_empty_object() {
    let input = "```tool_call\n{\"name\":\"ping\"}\n```";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0]), json!({}));
}

#[test]
fn fenced_separate_text_and_calls_removes_fence() {
    let input = "Running tool now.\n```tool_call\n{\"name\":\"ls\",\"arguments\":{}}\n```\nDone.";
    let (plain, calls) = separate_text_and_calls(input);
    assert_eq!(calls.len(), 1);
    assert!(!plain.contains("```tool_call"));
    assert!(plain.contains("Running tool now."));
    assert!(plain.contains("Done."));
}

#[test]
fn fenced_invalid_json_in_separate_text_and_calls_yields_empty_calls() {
    let input = "Oops.\n```tool_call\n{bad json!!!}\n```";
    let (plain, calls) = separate_text_and_calls(input);
    assert!(calls.is_empty());
    assert_eq!(plain, "Oops.");
}

#[test]
fn fenced_with_trailing_spaces_after_tag() {
    let input = "```tool_call   \n{\"name\":\"a\",\"arguments\":{\"k\":\"v\"}}\n```";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "a");
}

#[test]
fn fenced_combined_single_quotes_and_trailing_comma_and_truncation() {
    let input = "```tool_call\n{'name':'fs_read','arguments':{'path':'src/main.rs',\n```";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_read");
    assert_eq!(parse_args(&calls[0])["path"], "src/main.rs");
}

#[test]
fn fenced_inside_bare_tool_call_not_double_parsed() {
    let input = "<tool_call>\n```tool_call\n{\"name\":\"fs_read\",\"arguments\":{\"path\":\"a.rs\"}}\n```\n</tool_call>";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1, "must not double-parse fenced block nested inside bare <tool_call>");
    assert_eq!(calls[0].function.name, "fs_read");
}

#[test]
fn fenced_regular_json_code_block_not_parsed_as_tool_call() {
    let input = "Example:\n```json\n{\"name\":\"not_a_call\",\"arguments\":{}}\n```";
    let calls = parse_tool_calls(input).unwrap();
    assert!(calls.is_empty());
}

#[test]
fn fenced_array_where_one_entry_has_no_name_keeps_valid_entry() {
    let input = "```tool_call\n[{\"arguments\":{}},{\"name\":\"valid\",\"arguments\":{\"ok\":true}}]\n```";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "valid");
}

#[test]
fn fenced_null_value_returns_err() {
    let input = "```tool_call\nnull\n```";
    assert!(parse_tool_calls(input).is_err());
}

// ============================================================================
// Section F: Mixed heterogeneous formats in one message (30 tests)
// ============================================================================

#[test]
fn mixed_named_tool_call_then_bare_tool_call_preserves_order() {
    let input = r#"<tool_call name="first"><argument name="a">1</argument></tool_call>
<tool_call>{"name":"second","arguments":{"b":2}}</tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].function.name, "first");
    assert_eq!(calls[1].function.name, "second");
}

#[test]
fn mixed_bare_tool_call_then_named_tool_call_preserves_order() {
    let input = r#"<tool_call>{"name":"first","arguments":{"a":1}}</tool_call>
<tool_call name="second"><argument name="b">2</argument></tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].function.name, "first");
    assert_eq!(calls[1].function.name, "second");
}

#[test]
fn mixed_bare_tool_call_then_function_calls_preserves_order() {
    let input = r#"<tool_call>{"name":"first","arguments":{}}</tool_call>
<function_calls><invoke name="second"><parameter name="k">v</parameter></invoke></function_calls>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].function.name, "first");
    assert_eq!(calls[1].function.name, "second");
}

#[test]
fn mixed_function_calls_then_tool_use_preserves_order() {
    let input = r#"<function_calls><invoke name="first"></invoke></function_calls>
<tool_use><name>second</name><arguments>{"x":2}</arguments></tool_use>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].function.name, "first");
    assert_eq!(calls[1].function.name, "second");
}

#[test]
fn mixed_tool_use_then_fenced_tool_call_preserves_order() {
    let input = "<tool_use><name>first</name><arguments>{}</arguments></tool_use>\n```tool_call\n{\"name\":\"second\",\"arguments\":{}}\n```";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].function.name, "first");
    assert_eq!(calls[1].function.name, "second");
}

#[test]
fn mixed_fenced_then_function_calls_preserves_order() {
    let input = "```tool_call\n{\"name\":\"first\",\"arguments\":{}}\n```\n<function_calls><invoke name=\"second\"></invoke></function_calls>";
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].function.name, "first");
    assert_eq!(calls[1].function.name, "second");
}

#[test]
fn mixed_function_call_singular_and_tool_calls_plural() {
    let input = r#"<function_call name="first"><arguments>{"n":1}</arguments></function_call>
<tool_calls>[{"name":"second","arguments":{"n":2}}]</tool_calls>"#;
    let calls = parse_tool_calls(input).unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].function.name, "first");
    assert_eq!(calls[1].function.name, "second");
}

#[test]
fn mixed_all_six_formats_in_one_message_in_document_order() {
    let input = concat!(
        "Start.\n",
        "```tool_call\n{\"name\":\"t1\",\"arguments\":{\"i\":1}}\n```\n",
        "<tool_call>{\"name\":\"t2\",\"arguments\":{\"i\":2}}</tool_call>\n",
        "<tool_use><name>t3</name><arguments>{\"i\":3}</arguments></tool_use>\n",
        "<function_call name=\"t4\"><arguments>{\"i\":4}</arguments></function_call>\n",
        "<tool_call name=\"t5\"><argument name=\"i\">5</argument></tool_call>\n",
        "<function_calls><invoke name=\"t6\"><parameter name=\"i\">6</parameter></invoke></function_calls>\n",
        "End."
    );
    let (plain, calls) = separate_text_and_calls(input);
    let names: Vec<&str> = calls.iter().map(|c| c.function.name.as_str()).collect();
    assert_eq!(names, vec!["t1", "t2", "t3", "t4", "t5", "t6"]);
    assert!(plain.contains("Start.") && plain.contains("End."));
    assert!(!plain.contains("tool_call") && !plain.contains("tool_use") && !plain.contains("function_call"));
}

#[test]
fn mixed_think_plus_two_different_formats() {
    let input = r#"<think><tool_call>{"name":"ghost","arguments":{}}</tool_call></think>
<tool_use><name>real1</name><arguments>{}</arguments></tool_use>
<tool_call>{"name":"real2","arguments":{}}</tool_call>"#;
    let calls = parse_tool_calls(input).unwrap();
    let names: Vec<&str> = calls.iter().map(|c| c.function.name.as_str()).collect();
    assert_eq!(names, vec!["real1", "real2"]);
}

#[test]
fn mixed_function_calls_and_tool_calls_both_present() {
    let input = r#"<function_calls><invoke name="fc1"></invoke></function_calls>
<tool_calls><invoke name="tc2"></invoke></tool_calls>"#;
    let calls = parse_tool_calls(input).unwrap();
    let names: Vec<&str> = calls.iter().map(|c| c.function.name.as_str()).collect();
    assert_eq!(names, vec!["fc1", "tc2"]);
}

#[test]
fn mixed_tool_calls_before_function_calls_order_preserved() {
    let input = r#"<tool_calls><invoke name="tc1"></invoke></tool_calls>
<function_calls><invoke name="fc2"></invoke></function_calls>"#;
    let calls = parse_tool_calls(input).unwrap();
    let names: Vec<&str> = calls.iter().map(|c| c.function.name.as_str()).collect();
    assert_eq!(names, vec!["tc1", "fc2"]);
}

macro_rules! mixed_pair_order_cases {
    ($(($name:ident, $first_block:expr, $second_block:expr, $n1:expr, $n2:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let input = format!("Intro\n{}\nMiddle\n{}\nOutro", $first_block, $second_block);
                let (plain, calls) = separate_text_and_calls(&input);
                assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
                assert_eq!(calls[0].function.name, $n1);
                assert_eq!(calls[1].function.name, $n2);
                assert!(plain.contains("Intro"));
                assert!(plain.contains("Middle"));
                assert!(plain.contains("Outro"));
            }
        )*
    };
}

mixed_pair_order_cases!(
    (mixed_pair_01, r#"<tool_call>{"name":"a","arguments":{}}</tool_call>"#, r#"<tool_use><name>b</name><arguments>{}</arguments></tool_use>"#, "a", "b"),
    (mixed_pair_02, r#"<tool_use><name>a</name><arguments>{}</arguments></tool_use>"#, r#"<tool_call>{"name":"b","arguments":{}}</tool_call>"#, "a", "b"),
    (mixed_pair_03, r#"<tool_call name="a"><argument name="x">1</argument></tool_call>"#, r#"<function_call name="b"><arguments>{}</arguments></function_call>"#, "a", "b"),
    (mixed_pair_04, r#"<function_call name="a"><arguments>{}</arguments></function_call>"#, r#"<tool_call name="b"><argument name="x">1</argument></tool_call>"#, "a", "b"),
    (mixed_pair_05, r#"<function_call><name>a</name><arguments>{}</arguments></function_call>"#, r#"<tool_call>{"name":"b","arguments":{}}</tool_call>"#, "a", "b"),
    (mixed_pair_06, r#"<tool_call>{"name":"a","arguments":{}}</tool_call>"#, r#"<function_call><name>b</name><arguments>{}</arguments></function_call>"#, "a", "b"),
    (mixed_pair_07, r#"<hermes:function_calls><invoke name="a"></invoke></hermes:function_calls>"#, r#"<tool_call>{"name":"b","arguments":{}}</tool_call>"#, "a", "b"),
    (mixed_pair_08, r#"<tool_call>{"name":"a","arguments":{}}</tool_call>"#, r#"<hermes:function_calls><invoke name="b"></invoke></hermes:function_calls>"#, "a", "b"),
    (mixed_pair_09, "```tool_call\n{\"name\":\"a\",\"arguments\":{}}\n```", r#"<tool_call>{"name":"b","arguments":{}}</tool_call>"#, "a", "b"),
    (mixed_pair_10, r#"<tool_call>{"name":"a","arguments":{}}</tool_call>"#, "```tool_call\n{\"name\":\"b\",\"arguments\":{}}\n```", "a", "b"),
    (mixed_pair_11, "```tool_call\n{\"name\":\"a\",\"arguments\":{}}\n```", r#"<tool_call name="b"><arguments>{}</arguments></tool_call>"#, "a", "b"),
    (mixed_pair_12, r#"<tool_call name="a"><arguments>{}</arguments></tool_call>"#, "```tool_call\n{\"name\":\"b\",\"arguments\":{}}\n```", "a", "b"),
    (mixed_pair_13, r#"<tool_calls>[{"name":"a","arguments":{}}]</tool_calls>"#, r#"<tool_use><name>b</name><arguments>{}</arguments></tool_use>"#, "a", "b"),
    (mixed_pair_14, r#"<tool_use><name>a</name><arguments>{}</arguments></tool_use>"#, r#"<tool_calls>[{"name":"b","arguments":{}}]</tool_calls>"#, "a", "b"),
    (mixed_pair_15, r#"<function_calls><invoke name="a"></invoke></function_calls>"#, r#"<function_call name="b"><arguments>{}</arguments></function_call>"#, "a", "b"),
    (mixed_pair_16, r#"<function_call name="a"><arguments>{}</arguments></function_call>"#, r#"<function_calls><invoke name="b"></invoke></function_calls>"#, "a", "b"),
    (mixed_pair_17, r#"<tool_call name="a"><arguments>{"x":1}</arguments></tool_call>"#, r#"<tool_use><name>b</name><arguments>{"y":2}</arguments></tool_use>"#, "a", "b"),
    (mixed_pair_18, r#"<tool_use><name>a</name><arguments>{"x":1}</arguments></tool_use>"#, r#"<tool_call name="b"><arguments>{"y":2}</arguments></tool_call>"#, "a", "b"),
    (mixed_pair_19, r#"<ns:tool_call name="a"><argument name="k">v</argument></ns:tool_call>"#, r#"<ns:function_call name="b"><arguments>{}</arguments></ns:function_call>"#, "a", "b"),
);

// ============================================================================
// Section G: parse_streaming_tool_calls (30 tests)
// ============================================================================

#[test]
fn streaming_complete_bare_tool_call() {
    let calls = parse_streaming_tool_calls(r#"<tool_call>{"name":"fs_read","arguments":{"path":"a.rs"}}</tool_call>"#);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_read");
    assert_eq!(parse_args(&calls[0])["path"], "a.rs");
}

#[test]
fn streaming_truncated_missing_closing_tag_and_brace() {
    let calls = parse_streaming_tool_calls(r#"<tool_call>{"name":"fs_read","arguments":{"path":"a.rs"}"#);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_read");
    assert_eq!(parse_args(&calls[0])["path"], "a.rs");
}

#[test]
fn streaming_truncated_missing_two_braces() {
    let calls = parse_streaming_tool_calls(r#"<tool_call>{"name":"fs_read","arguments":{"path":"a.rs""#);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_read");
    assert_eq!(parse_args(&calls[0])["path"], "a.rs");
}

#[test]
fn streaming_truncated_mid_string_value() {
    let calls = parse_streaming_tool_calls(r#"<tool_call>{"name":"fs_read","arguments":{"path":"src/ma"#);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_read");
    assert_eq!(parse_args(&calls[0])["path"], "src/ma");
}

#[test]
fn streaming_truncated_trailing_escape_in_string() {
    let calls = parse_streaming_tool_calls(r#"<tool_call>{"name":"fs_read","arguments":{"path":"C:\\Users\"#);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_read");
}

#[test]
fn streaming_truncated_after_trailing_comma() {
    let calls = parse_streaming_tool_calls(r#"<tool_call>{"name":"patch","arguments":{"path":"a.rs","#);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "patch");
    assert_eq!(parse_args(&calls[0])["path"], "a.rs");
}

#[test]
fn streaming_truncated_after_dangling_colon() {
    let calls = parse_streaming_tool_calls(r#"<tool_call>{"name":"patch","arguments":{"path":"#);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "patch");
}

#[test]
fn streaming_truncated_after_dangling_key() {
    let calls = parse_streaming_tool_calls(r#"<tool_call>{"name":"git_status","arguments""#);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "git_status");
}

#[test]
fn streaming_truncated_only_name_and_comma() {
    let calls = parse_streaming_tool_calls(r#"<tool_call>{"name":"git_status","#);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "git_status");
    assert_eq!(parse_args(&calls[0]), json!({}));
}

#[test]
fn streaming_truncated_empty_arguments_open_brace() {
    let calls = parse_streaming_tool_calls(r#"<tool_call>{"name":"fs_list","arguments":{"#);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_list");
    assert_eq!(parse_args(&calls[0]), json!({}));
}

#[test]
fn streaming_complete_plus_truncated_trailing_recovers_both() {
    let input = r#"<tool_call>{"name":"first","arguments":{"a":1}}</tool_call>
<tool_call>{"name":"second","arguments":{"b":2"#;
    let calls = parse_streaming_tool_calls(input);
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].function.name, "first");
    assert_eq!(parse_args(&calls[0])["a"], 1);
    assert_eq!(calls[1].function.name, "second");
    assert_eq!(parse_args(&calls[1])["b"], 2);
}

#[test]
fn streaming_two_complete_plus_one_truncated_recovers_all_three() {
    let input = r#"<tool_call>{"name":"c1","arguments":{}}</tool_call>
<tool_call>{"name":"c2","arguments":{"x":1}}</tool_call>
<tool_call>{"name":"c3","arguments":{"y":"hel"#;
    let calls = parse_streaming_tool_calls(input);
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0].function.name, "c1");
    assert_eq!(calls[1].function.name, "c2");
    assert_eq!(calls[2].function.name, "c3");
    assert_eq!(parse_args(&calls[2])["y"], "hel");
}

#[test]
fn streaming_truncated_inside_think_block_is_ignored() {
    let calls = parse_streaming_tool_calls(r#"<think><tool_call>{"name":"evil","arguments":{"x":1"#);
    assert!(calls.is_empty());
}

#[test]
fn streaming_truncated_inside_reasoning_block_is_ignored() {
    let calls = parse_streaming_tool_calls(r#"<reasoning><tool_call>{"name":"evil","arguments":{}"#);
    assert!(calls.is_empty());
}

#[test]
fn streaming_truncated_after_closed_think_block_is_recovered() {
    let input = r#"<think>thinking</think><tool_call>{"name":"web_search","arguments":{"query":"rust"#;
    let calls = parse_streaming_tool_calls(input);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "web_search");
    assert_eq!(parse_args(&calls[0])["query"], "rust");
}

#[test]
fn streaming_truncated_after_orphan_think_closer_is_recovered() {
    let input = r#"pre-opened plan</think><tool_call>{"name":"memory","arguments":{"action":"add"#;
    let calls = parse_streaming_tool_calls(input);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "memory");
    assert_eq!(parse_args(&calls[0])["action"], "add");
}

#[test]
fn streaming_truncated_with_markdown_json_fence() {
    let input = "<tool_call>\n```json\n{\"name\":\"fs_read\",\"arguments\":{\"path\":\"lib.rs\"";
    let calls = parse_streaming_tool_calls(input);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_read");
    assert_eq!(parse_args(&calls[0])["path"], "lib.rs");
}

#[test]
fn streaming_truncated_nested_array_in_arguments() {
    let input = r#"<tool_call>{"name":"batch","arguments":{"items":["a","b"#;
    let calls = parse_streaming_tool_calls(input);
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["items"], json!(["a", "b"]));
}

#[test]
fn streaming_truncated_nested_object_in_arguments() {
    let input = r#"<tool_call>{"name":"req","arguments":{"headers":{"accept":"json"#;
    let calls = parse_streaming_tool_calls(input);
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["headers"]["accept"], "json");
}

#[test]
fn streaming_truncated_utf8_emoji_and_cjk() {
    let input = r#"<tool_call>{"name":"send_message","arguments":{"text":"🚀 こんにちは äöü"#;
    let calls = parse_streaming_tool_calls(input);
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["text"], "🚀 こんにちは äöü");
}

#[test]
fn streaming_truncated_only_open_tag_returns_empty() {
    assert!(parse_streaming_tool_calls("Hello <tool_call>").is_empty());
}

#[test]
fn streaming_truncated_only_open_brace_returns_empty() {
    assert!(parse_streaming_tool_calls("<tool_call>{").is_empty());
}

#[test]
fn streaming_truncated_incomplete_name_field_not_yet_valued() {
    assert!(parse_streaming_tool_calls(r#"<tool_call>{"na"#).is_empty());
}

#[test]
fn streaming_truncated_single_quoted_json() {
    let calls = parse_streaming_tool_calls("<tool_call>{'name':'terminal','arguments':{'cmd':'pwd'");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "terminal");
    assert_eq!(parse_args(&calls[0])["cmd"], "pwd");
}

#[test]
fn streaming_truncated_numeric_arg_value() {
    let calls = parse_streaming_tool_calls(r#"<tool_call>{"name":"sleep","arguments":{"ms":250"#);
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["ms"], 250);
}

#[test]
fn streaming_truncated_boolean_arg_value() {
    let calls = parse_streaming_tool_calls(r#"<tool_call>{"name":"flag","arguments":{"ok":true"#);
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["ok"], true);
}

#[test]
fn streaming_plain_text_no_tool_calls_returns_empty() {
    assert!(parse_streaming_tool_calls("Just normal assistant prose.").is_empty());
}

#[test]
fn streaming_complete_function_calls_format_also_returned() {
    let input = r#"<function_calls><invoke name="search"><parameter name="q">test</parameter></invoke></function_calls>"#;
    let calls = parse_streaming_tool_calls(input);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "search");
}

#[test]
fn streaming_complete_tool_use_plus_truncated_bare_tool_call() {
    let input = r#"<tool_use><name>first</name><arguments>{}</arguments></tool_use>
<tool_call>{"name":"second","arguments":{"k":"v"#;
    let calls = parse_streaming_tool_calls(input);
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].function.name, "first");
    assert_eq!(calls[1].function.name, "second");
}

#[test]
fn streaming_garbage_after_unclosed_tool_call_never_panics() {
    let calls = parse_streaming_tool_calls("<tool_call>@@@not json at all!!!");
    assert!(calls.is_empty());
}

// ============================================================================
// Section H: repair_json_args defects matrix (35 tests)
// ============================================================================

macro_rules! repair_ok_cases {
    ($(($name:ident, $input:expr, $expected:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let got = repair_json_args($input).expect("expected repair_json_args to succeed");
                assert_eq!(got, $expected);
                // Idempotency check on repaired output
                assert_eq!(repair_json_args(&got.to_string()), Some(got));
            }
        )*
    };
}

repair_ok_cases!(
    (repair_strict_empty_object, "{}", json!({})),
    (repair_strict_empty_array, "[]", json!([])),
    (repair_strict_nested, r#"{"a":{"b":[1,true,null,"x"]}}"#, json!({"a":{"b":[1,true,null,"x"]}})),
    (repair_leading_trailing_whitespace, "  \n\t {\"k\": 1} \r\n ", json!({"k": 1})),
    (repair_raw_newline_in_double_quoted_string, "{\"msg\":\"hello\nworld\"}", json!({"msg": "hello\nworld"})),
    (repair_raw_tab_in_double_quoted_string, "{\"msg\":\"a\tb\"}", json!({"msg": "a\tb"})),
    (repair_raw_cr_in_double_quoted_string, "{\"msg\":\"a\rb\"}", json!({"msg": "a\rb"})),
    (repair_single_quoted_object, "{'a': 'b', 'c': 3}", json!({"a": "b", "c": 3})),
    (repair_single_quoted_with_inner_double_quote, r#"{'msg': 'say "hi"'}"#, json!({"msg": "say \"hi\""})),
    (repair_single_quoted_with_escaped_apostrophe, r#"{'msg': 'it\'s ok'}"#, json!({"msg": "it's ok"})),
    (repair_double_quoted_with_apostrophe_preserved, r#"{"msg": "don't break", 'k': 1}"#, json!({"msg": "don't break", "k": 1})),
    (repair_single_quoted_array, "['one', 'two', 'three']", json!(["one", "two", "three"])),
    (repair_unquoted_simple_keys, r#"{path: "a.rs", line: 42}"#, json!({"path": "a.rs", "line": 42})),
    (repair_unquoted_underscore_and_dollar_keys, r#"{_id: 1, $ref_name: "ok"}"#, json!({"_id": 1, "$ref_name": "ok"})),
    (repair_unquoted_nested_keys, r#"{outer: {inner_key: [1, 2]}}"#, json!({"outer": {"inner_key": [1, 2]}})),
    (repair_trailing_comma_object, r#"{"a": 1, "b": 2,}"#, json!({"a": 1, "b": 2})),
    (repair_trailing_comma_array, r#"[1, 2, 3, ]"#, json!([1, 2, 3])),
    (repair_trailing_comma_nested, r#"{"a": [1, 2,], "b": {"c": 3,},}"#, json!({"a": [1, 2], "b": {"c": 3}})),
    (repair_truncated_single_brace, r#"{"a": 1"#, json!({"a": 1})),
    (repair_truncated_array, r#"[1, 2, 3"#, json!([1, 2, 3])),
    (repair_truncated_nested_two_levels, r#"{"a": {"b": 2"#, json!({"a": {"b": 2}})),
    (repair_truncated_nested_array_object, r#"{"items": [{"id": 1}, {"id": 2"#, json!({"items": [{"id": 1}, {"id": 2}]})),
    (repair_truncated_after_comma_in_array, r#"{"items": [1, 2,"#, json!({"items": [1, 2]})),
    (repair_combined_unquoted_single_trailing_trunc, "{cmd: 'echo hi', args: ['-n',", json!({"cmd": "echo hi", "args": ["-n"]})),
    (repair_comma_inside_string_not_stripped, r#"{"text": "a,}", "n": 1,}"#, json!({"text": "a,}", "n": 1})),
    (repair_colon_inside_string_not_quoted, r#"{"url": "https://example.org", k: 2}"#, json!({"url": "https://example.org", "k": 2})),
    (repair_braces_inside_string_not_miscounted, r#"{"code": "{ [ (", "ok": true"#, json!({"code": "{ [ (", "ok": true})),
    (repair_escaped_quote_inside_double_string, r#"{"s": "a\"b",}"#, json!({"s": "a\"b"})),
    (repair_utf8_in_single_quoted_json, "{'stadt': 'München', 'emoji': '🦀'}", json!({"stadt": "München", "emoji": "🦀"})),
);

macro_rules! repair_none_cases {
    ($(($name:ident, $input:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                assert!(repair_json_args($input).is_none(), "expected None for {:?}", $input);
            }
        )*
    };
}

repair_none_cases!(
    (repair_none_empty, ""),
    (repair_none_whitespace_only, "   \n\t  "),
    (repair_none_plain_english, "hello world"),
    (repair_none_bad_json_bang, "{bad json!!!}"),
    (repair_none_bare_unquoted_value, "{cmd: ls}"),
    (repair_none_unclosed_single_quote, "{'a': 'unterminated"),
);

// ============================================================================
// Section I: Formatting helpers, round-trip, registry, UTF-8/Windows paths (25 tests)
// ============================================================================

#[test]
fn format_tools_xml_block_empty_returns_empty() {
    assert_eq!(format_tools_xml_block(&[]), "");
}

#[test]
fn format_tools_xml_block_single_tool_valid_json_line() {
    let schema = json!({
        "type": "function",
        "function": {
            "name": "fs_read",
            "description": "Read a file",
            "parameters": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
        }
    });
    let xml = format_tools_xml_block(std::slice::from_ref(&schema));
    assert!(xml.starts_with("<tools>\n"));
    assert!(xml.ends_with("\n</tools>"));
    let inner = xml
        .strip_prefix("<tools>\n")
        .unwrap()
        .strip_suffix("\n</tools>")
        .unwrap();
    let lines: Vec<&str> = inner.lines().collect();
    assert_eq!(lines.len(), 1);
    let parsed: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(parsed, schema);
}

#[test]
fn format_tools_xml_block_multiple_tools_one_json_per_line() {
    let schemas = vec![
        json!({"type": "function", "function": {"name": "a", "parameters": {"type": "object", "properties": {}}}}),
        json!({"type": "function", "function": {"name": "b", "parameters": {"type": "object", "properties": {}}}}),
        json!({"type": "function", "function": {"name": "c", "parameters": {"type": "object", "properties": {}}}}),
    ];
    let xml = format_tools_xml_block(&schemas);
    let inner = xml
        .strip_prefix("<tools>\n")
        .unwrap()
        .strip_suffix("\n</tools>")
        .unwrap();
    let lines: Vec<&str> = inner.lines().collect();
    assert_eq!(lines.len(), 3);
    for (line, expected) in lines.iter().zip(schemas.iter()) {
        let parsed: Value = serde_json::from_str(line).unwrap();
        assert_eq!(&parsed, expected);
    }
}

#[test]
fn format_tool_response_xml_object_result() {
    let xml = format_tool_response_xml("call_42", "fs_read", &json!({"ok": true, "lines": 12}));
    assert!(xml.starts_with("<tool_response>"));
    assert!(xml.ends_with("</tool_response>"));
    let inner = xml
        .strip_prefix("<tool_response>")
        .unwrap()
        .strip_suffix("</tool_response>")
        .unwrap();
    let parsed: Value = serde_json::from_str(inner).unwrap();
    assert_eq!(parsed["call_id"], "call_42");
    assert_eq!(parsed["name"], "fs_read");
    assert_eq!(parsed["content"]["ok"], true);
    assert_eq!(parsed["content"]["lines"], 12);
}

#[test]
fn format_tool_response_xml_string_result() {
    let xml = format_tool_response_xml("call_1", "terminal", &json!("exit 0\nok"));
    let inner = xml
        .strip_prefix("<tool_response>")
        .unwrap()
        .strip_suffix("</tool_response>")
        .unwrap();
    let parsed: Value = serde_json::from_str(inner).unwrap();
    assert_eq!(parsed["call_id"], "call_1");
    assert_eq!(parsed["name"], "terminal");
    assert_eq!(parsed["content"], "exit 0\nok");
}

#[test]
fn format_tool_response_xml_null_and_array_results() {
    let xml_null = format_tool_response_xml("c0", "noop", &Value::Null);
    let p_null: Value = serde_json::from_str(
        xml_null.strip_prefix("<tool_response>").unwrap().strip_suffix("</tool_response>").unwrap(),
    )
    .unwrap();
    assert!(p_null["content"].is_null());

    let xml_arr = format_tool_response_xml("c1", "fs_list", &json!(["a.rs", "b.rs"]));
    let p_arr: Value = serde_json::from_str(
        xml_arr.strip_prefix("<tool_response>").unwrap().strip_suffix("</tool_response>").unwrap(),
    )
    .unwrap();
    assert_eq!(p_arr["content"], json!(["a.rs", "b.rs"]));
}

#[test]
fn format_tool_response_xml_utf8_and_special_chars() {
    let xml = format_tool_response_xml("call_ü", "search", &json!({"snippet": "C:\\Users\\äöü \"quoted\" 🚀"}));
    let inner = xml
        .strip_prefix("<tool_response>")
        .unwrap()
        .strip_suffix("</tool_response>")
        .unwrap();
    let parsed: Value = serde_json::from_str(inner).unwrap();
    assert_eq!(parsed["call_id"], "call_ü");
    assert_eq!(parsed["content"]["snippet"], "C:\\Users\\äöü \"quoted\" 🚀");
}

#[test]
fn format_tool_calls_empty_returns_empty() {
    assert_eq!(format_tool_calls(&[]), "");
}

#[test]
fn format_tool_calls_roundtrip_single_call() {
    let orig = vec![ToolCall {
        id: "call_rt_1".into(),
        function: FunctionCall {
            name: "search".into(),
            arguments: json!({"query": "rust parser", "limit": 5}).to_string(),
        },
        extra_content: None,
    }];
    let xml = format_tool_calls(&orig);
    let reparsed = parse_tool_calls(&xml).unwrap();
    assert_eq!(reparsed.len(), 1);
    assert_eq!(reparsed[0].function.name, "search");
    let args = parse_args(&reparsed[0]);
    assert_eq!(args["query"], "rust parser");
    assert_eq!(args["limit"], 5);
}

#[test]
fn format_tool_calls_roundtrip_multiline_string_param() {
    let orig = vec![ToolCall {
        id: "call_rt_2".into(),
        function: FunctionCall {
            name: "write_file".into(),
            arguments: json!({"path": "a.txt", "content": "line 1\nline 2\nline 3"}).to_string(),
        },
        extra_content: None,
    }];
    let xml = format_tool_calls(&orig);
    let reparsed = parse_tool_calls(&xml).unwrap();
    assert_eq!(reparsed.len(), 1);
    assert_eq!(parse_args(&reparsed[0])["content"], "line 1\nline 2\nline 3");
}

#[test]
fn format_tool_calls_roundtrip_multiple_calls() {
    let orig = vec![
        ToolCall {
            id: "c1".into(),
            function: FunctionCall {
                name: "fs_read".into(),
                arguments: json!({"path": "a.rs"}).to_string(),
            },
            extra_content: None,
        },
        ToolCall {
            id: "c2".into(),
            function: FunctionCall {
                name: "fs_read".into(),
                arguments: json!({"path": "b.rs"}).to_string(),
            },
            extra_content: None,
        },
    ];
    let xml = format_tool_calls(&orig);
    let reparsed = parse_tool_calls(&xml).unwrap();
    assert_eq!(reparsed.len(), 2);
    assert_eq!(parse_args(&reparsed[0])["path"], "a.rs");
    assert_eq!(parse_args(&reparsed[1])["path"], "b.rs");
}

#[test]
fn parser_registry_register_and_retrieve_custom_parser() {
    #[derive(Clone)]
    struct DummyParser;
    impl ToolCallParser for DummyParser {
        fn parse(&self, _content: &str) -> Result<Vec<ToolCall>, ToolCallParseError> {
            Ok(vec![ToolCall {
                id: "custom_1".into(),
                function: FunctionCall {
                    name: "custom_tool".into(),
                    arguments: "{}".into(),
                },
                extra_content: None,
            }])
        }
        fn clone_box(&self) -> Box<dyn ToolCallParser> {
            Box::new(self.clone())
        }
    }
    register_parser("test_custom_matrix_parser", Box::new(DummyParser));
    let p = get_parser("test_custom_matrix_parser").expect("custom parser must exist");
    let calls = p.parse("anything").unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "custom_tool");
}

#[test]
fn parser_clone_box_preserves_hermes_behavior() {
    let boxed = HermesToolCallParser.clone_box();
    let calls = boxed
        .parse(r#"<tool_call>{"name":"ping","arguments":{"ok":true}}</tool_call>"#)
        .unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "ping");
}

macro_rules! utf8_windows_path_cases {
    ($(($name:ident, $path:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let payload = json!({"name": "fs_read", "arguments": {"path": $path}});
                let input = format!("Prüfe Datei:\n<tool_call>{payload}</tool_call>");
                let (plain, calls) = separate_text_and_calls(&input);
                assert_eq!(plain, "Prüfe Datei:");
                assert_eq!(calls.len(), 1);
                assert_eq!(parse_args(&calls[0])["path"], $path);
            }
        )*
    };
}

utf8_windows_path_cases!(
    (utf8_win_path_standard, r"C:\Users\dev\project\src\main.rs"),
    (utf8_win_path_spaces_umlauts, r"C:\Users\Jürgen Müller\Dokumente\Bericht 2026.md"),
    (utf8_win_path_cjk, r"C:\作業\日本語ファイル\テスト.rs"),
    (utf8_win_path_korean, r"C:\프로젝트\한국어\코드.py"),
    (utf8_win_path_arabic, r"C:\ملفات\اختبار\بيانات.json"),
    (utf8_win_path_cyrillic, r"C:\Пользователи\тест\файл.txt"),
    (utf8_win_path_emoji, r"C:\Users\dev\🚀_hermes\🦀_lib.rs"),
    (utf8_posix_path_umlauts_emoji, "/home/über/projekte/🌈/config.toml"),
    (utf8_mixed_script_payload, "Grüß Gott 世界 مرحبا Привет 🌍✨"),
    (utf8_quotes_and_backslashes, r#"C:\dir\sub "quoted" \end\"#),
    (utf8_zero_width_and_combining, "cafe\u{0301}_na\u{00EF}ve.txt"),
    (utf8_long_nested_windows_path, r"D:\Workspace\Hermes_rust\crates\hermes-tools\src\tool_call_parser.rs"),
);
