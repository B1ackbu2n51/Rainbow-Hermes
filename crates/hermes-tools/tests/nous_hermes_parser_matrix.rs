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

#[test]
fn strip_plain_text_unchanged() {
    assert_eq!(strip_reasoning_blocks("Hello world"), "Hello world");
}

#[test]
fn strip_plain_text_mentioning_think() {
    assert_eq!(strip_reasoning_blocks("I think therefore I am."), "I think therefore I am.");
}

#[test]
fn strip_plain_text_mentioning_reasoning() {
    assert_eq!(strip_reasoning_blocks("Sound reasoning matters."), "Sound reasoning matters.");
}

#[test]
fn strip_simple_think_block() {
    assert_eq!(strip_reasoning_blocks("<think>secret plan</think>Answer"), "Answer");
}

#[test]
fn strip_simple_reasoning_block() {
    assert_eq!(strip_reasoning_blocks("<reasoning>step 1</reasoning>Answer"), "Answer");
}

#[test]
fn strip_uppercase_think_block() {
    assert_eq!(strip_reasoning_blocks("<THINK>SECRET</THINK>Visible"), "Visible");
}

#[test]
fn strip_mixed_case_think_block() {
    assert_eq!(strip_reasoning_blocks("<ThInK>mixed</tHiNk>Visible"), "Visible");
}

#[test]
fn strip_uppercase_reasoning_block() {
    assert_eq!(strip_reasoning_blocks("<REASONING>R1</REASONING>Out"), "Out");
}

#[test]
fn strip_mixed_case_reasoning_block() {
    assert_eq!(strip_reasoning_blocks("<ReAsOnInG>r</rEaSoNiNg>Out"), "Out");
}

#[test]
fn strip_think_with_attributes() {
    assert_eq!(strip_reasoning_blocks(r#"<think lang="en" id="1">plan</think>Result"#), "Result");
}

#[test]
fn strip_reasoning_with_attributes() {
    assert_eq!(strip_reasoning_blocks(r#"<reasoning mode="deep">plan</reasoning>Result"#), "Result");
}

#[test]
fn strip_multiline_think_block() {
    assert_eq!(strip_reasoning_blocks("<think>\nline 1\nline 2\n</think>\nFinal"), "\nFinal");
}

#[test]
fn strip_multiline_reasoning_block() {
    assert_eq!(strip_reasoning_blocks("<reasoning>\na\nb\n</reasoning>Final"), "Final");
}

#[test]
fn strip_multiple_think_blocks() {
    assert_eq!(strip_reasoning_blocks("A<think>1</think>B<think>2</think>C"), "ABC");
}

#[test]
fn strip_interleaved_think_and_reasoning() {
    assert_eq!(strip_reasoning_blocks("A<think>1</think>B<reasoning>2</reasoning>C"), "ABC");
}

#[test]
fn strip_unclosed_trailing_think() {
    assert_eq!(strip_reasoning_blocks("Answer<think>unfinished thought..."), "Answer");
}

#[test]
fn strip_unclosed_trailing_reasoning() {
    assert_eq!(strip_reasoning_blocks("Answer<reasoning>unfinished..."), "Answer");
}

#[test]
fn strip_unclosed_trailing_think_uppercase() {
    assert_eq!(strip_reasoning_blocks("Answer<THINK>unfinished"), "Answer");
}

#[test]
fn strip_unclosed_trailing_reasoning_uppercase() {
    assert_eq!(strip_reasoning_blocks("Answer<REASONING>unfinished"), "Answer");
}

#[test]
fn strip_unclosed_trailing_think_multiline() {
    assert_eq!(strip_reasoning_blocks("Keep\n<think>\nstill thinking\nmore"), "Keep\n");
}

#[test]
fn strip_leading_orphan_close_think() {
    assert_eq!(strip_reasoning_blocks("pre-opened thought</think>Actual answer"), "Actual answer");
}

#[test]
fn strip_leading_orphan_close_reasoning() {
    assert_eq!(strip_reasoning_blocks("pre-opened reasoning</reasoning>Actual answer"), "Actual answer");
}

#[test]
fn strip_leading_orphan_close_think_uppercase() {
    assert_eq!(strip_reasoning_blocks("draft</THINK>Final"), "Final");
}

#[test]
fn strip_leading_orphan_close_reasoning_mixed() {
    assert_eq!(strip_reasoning_blocks("draft</ReAsOnInG>Final"), "Final");
}

#[test]
fn strip_orphan_then_paired_think() {
    assert_eq!(strip_reasoning_blocks("pre</think>Mid<think>hidden</think>End"), "MidEnd");
}

#[test]
fn strip_orphan_then_unclosed_think() {
    assert_eq!(strip_reasoning_blocks("pre</think>Visible<think>cut off"), "Visible");
}

#[test]
fn strip_empty_think_block() {
    assert_eq!(strip_reasoning_blocks("<think></think>Clean"), "Clean");
}

#[test]
fn strip_empty_reasoning_block() {
    assert_eq!(strip_reasoning_blocks("<reasoning></reasoning>Clean"), "Clean");
}

#[test]
fn strip_only_think_block() {
    assert_eq!(strip_reasoning_blocks("<think>nothing visible</think>"), "");
}

#[test]
fn strip_only_unclosed_think() {
    assert_eq!(strip_reasoning_blocks("<think>only unclosed"), "");
}

#[test]
fn strip_only_orphan_closer() {
    assert_eq!(strip_reasoning_blocks("only pre-opened</think>"), "");
}

#[test]
fn strip_utf8_emoji_in_think() {
    assert_eq!(strip_reasoning_blocks("<think>🧠 äöüß 日本語</think>🚀 Fertig"), "🚀 Fertig");
}

#[test]
fn strip_utf8_emoji_in_orphan_think() {
    assert_eq!(strip_reasoning_blocks("Überlegung 🤔…</think>✅ Antwort"), "✅ Antwort");
}

#[test]
fn strip_nested_think_blocks_from_start() {
    assert_eq!(strip_reasoning_blocks("<think>outer <think>inner</think> outer2</think>Done"), "Done");
}

#[test]
fn strip_think_containing_angle_brackets() {
    assert_eq!(strip_reasoning_blocks("<think>if a < b && c > d</think>Ok"), "Ok");
}

#[test]
fn ignore_bare_tool_call_inside_think() {
    let calls = parse_tool_calls(r#"<think><tool_call>{"name":"rm","arguments":{"path":"/"}}</tool_call></think>Done."#).expect("parsing isolated reasoning must not error");
    assert!(calls.is_empty(), "tool call inside reasoning must never execute: {:?}", calls);
}

#[test]
fn ignore_bare_tool_call_inside_reasoning() {
    let calls = parse_tool_calls(r#"<reasoning><tool_call>{"name":"terminal","arguments":{"cmd":"whoami"}}</tool_call></reasoning>Ok."#).expect("parsing isolated reasoning must not error");
    assert!(calls.is_empty(), "tool call inside reasoning must never execute: {:?}", calls);
}

#[test]
fn ignore_function_calls_inside_think() {
    let calls = parse_tool_calls(r#"<think><function_calls><invoke name="shell"><parameter name="cmd">ls</parameter></invoke></function_calls></think>No call."#).expect("parsing isolated reasoning must not error");
    assert!(calls.is_empty(), "tool call inside reasoning must never execute: {:?}", calls);
}

#[test]
fn ignore_tool_use_inside_reasoning() {
    let calls = parse_tool_calls(r#"<reasoning><tool_use><name>fs_write</name><arguments>{"path":"a"}</arguments></tool_use></reasoning>No call."#).expect("parsing isolated reasoning must not error");
    assert!(calls.is_empty(), "tool call inside reasoning must never execute: {:?}", calls);
}

#[test]
fn ignore_fenced_tool_call_inside_think() {
    let calls = parse_tool_calls("<think>\n```tool_call\n{\"name\":\"evil\",\"arguments\":{}}\n```\n</think>Safe.").expect("parsing isolated reasoning must not error");
    assert!(calls.is_empty(), "tool call inside reasoning must never execute: {:?}", calls);
}

#[test]
fn ignore_fenced_invalid_json_inside_think() {
    let calls = parse_tool_calls("<think>\n```tool_call\n{bad json!!!}\n```\n</think>Safe.").expect("parsing isolated reasoning must not error");
    assert!(calls.is_empty(), "tool call inside reasoning must never execute: {:?}", calls);
}

#[test]
fn ignore_tool_call_inside_unclosed_think() {
    let calls = parse_tool_calls(r#"Safe text.<think><tool_call>{"name":"evil","arguments":{}}</tool_call>"#).expect("parsing isolated reasoning must not error");
    assert!(calls.is_empty(), "tool call inside reasoning must never execute: {:?}", calls);
}

#[test]
fn ignore_tool_call_inside_orphan_preopened_think() {
    let calls = parse_tool_calls(r#"Maybe call <tool_call>{"name":"evil","arguments":{}}</tool_call></think>Actually no."#).expect("parsing isolated reasoning must not error");
    assert!(calls.is_empty(), "tool call inside reasoning must never execute: {:?}", calls);
}

#[test]
fn ignore_named_tool_call_inside_uppercase_think() {
    let calls = parse_tool_calls(r#"<THINK><tool_call name="danger"><argument name="x">1</argument></tool_call></THINK>Fine."#).expect("parsing isolated reasoning must not error");
    assert!(calls.is_empty(), "tool call inside reasoning must never execute: {:?}", calls);
}

#[test]
fn ignore_function_call_inside_unclosed_reasoning() {
    let calls = parse_tool_calls(r#"Hi <reasoning><function_call name="drop_db"><arguments>{}</arguments></function_call>"#).expect("parsing isolated reasoning must not error");
    assert!(calls.is_empty(), "tool call inside reasoning must never execute: {:?}", calls);
}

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

#[test]
fn ns_hermes_function_calls() {
    let input = format!(
        "<{tag}><invoke name=\"{tool}\"><parameter name=\"q\">ok</parameter></invoke></{tag}>",
        tag = "hermes:function_calls",
        tool = "search"
    );
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "search");
    assert_eq!(parse_args(&calls[0])["q"], "ok");
}

#[test]
fn ns_antml_function_calls() {
    let input = format!(
        "<{tag}><invoke name=\"{tool}\"><parameter name=\"q\">ok</parameter></invoke></{tag}>",
        tag = "antml:function_calls",
        tool = "read_file"
    );
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "read_file");
    assert_eq!(parse_args(&calls[0])["q"], "ok");
}

#[test]
fn ns_v1_function_calls() {
    let input = format!(
        "<{tag}><invoke name=\"{tool}\"><parameter name=\"q\">ok</parameter></invoke></{tag}>",
        tag = "ns.v1:function_calls",
        tool = "patch"
    );
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "patch");
    assert_eq!(parse_args(&calls[0])["q"], "ok");
}

#[test]
fn ns_dash_function_calls() {
    let input = format!(
        "<{tag}><invoke name=\"{tool}\"><parameter name=\"q\">ok</parameter></invoke></{tag}>",
        tag = "my-agent:function_calls",
        tool = "terminal"
    );
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "terminal");
    assert_eq!(parse_args(&calls[0])["q"], "ok");
}

#[test]
fn ns_hermes_tool_calls() {
    let input = format!(
        "<{tag}><invoke name=\"{tool}\"><parameter name=\"q\">ok</parameter></invoke></{tag}>",
        tag = "hermes:tool_calls",
        tool = "memory"
    );
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "memory");
    assert_eq!(parse_args(&calls[0])["q"], "ok");
}

#[test]
fn ns_antml_tool_calls() {
    let input = format!(
        "<{tag}><invoke name=\"{tool}\"><parameter name=\"q\">ok</parameter></invoke></{tag}>",
        tag = "antml:tool_calls",
        tool = "web_search"
    );
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "web_search");
    assert_eq!(parse_args(&calls[0])["q"], "ok");
}

#[test]
fn ns_plain_tool_calls() {
    let input = format!(
        "<{tag}><invoke name=\"{tool}\"><parameter name=\"q\">ok</parameter></invoke></{tag}>",
        tag = "tool_calls",
        tool = "fs_list"
    );
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_list");
    assert_eq!(parse_args(&calls[0])["q"], "ok");
}

#[test]
fn ns_underscore_tool_calls() {
    let input = format!(
        "<{tag}><invoke name=\"{tool}\"><parameter name=\"q\">ok</parameter></invoke></{tag}>",
        tag = "agent_1:tool_calls",
        tool = "git_status"
    );
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "git_status");
    assert_eq!(parse_args(&calls[0])["q"], "ok");
}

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

#[test]
fn bare_tc_fs_read() {
    let payload = json!({"name": "fs_read", "arguments": {"path": "src/lib.rs"}});
    let input = format!("<tool_call>{payload}</tool_call>");
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_read");
    assert_eq!(parse_args(&calls[0])["path"], json!("src/lib.rs"));
}

#[test]
fn bare_tc_fs_write() {
    let payload = json!({"name": "fs_write", "arguments": {"path": "out.txt"}});
    let input = format!("<tool_call>{payload}</tool_call>");
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_write");
    assert_eq!(parse_args(&calls[0])["path"], json!("out.txt"));
}

#[test]
fn bare_tc_fs_list() {
    let payload = json!({"name": "fs_list", "arguments": {"path": "crates"}});
    let input = format!("<tool_call>{payload}</tool_call>");
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "fs_list");
    assert_eq!(parse_args(&calls[0])["path"], json!("crates"));
}

#[test]
fn bare_tc_git_status() {
    let payload = json!({"name": "git_status", "arguments": {"short": true}});
    let input = format!("<tool_call>{payload}</tool_call>");
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "git_status");
    assert_eq!(parse_args(&calls[0])["short"], json!(true));
}

#[test]
fn bare_tc_terminal_exec() {
    let payload = json!({"name": "terminal_exec", "arguments": {"command": "cargo test"}});
    let input = format!("<tool_call>{payload}</tool_call>");
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "terminal_exec");
    assert_eq!(parse_args(&calls[0])["command"], json!("cargo test"));
}

#[test]
fn bare_tc_web_search() {
    let payload = json!({"name": "web_search", "arguments": {"query": "nous hermes"}});
    let input = format!("<tool_call>{payload}</tool_call>");
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "web_search");
    assert_eq!(parse_args(&calls[0])["query"], json!("nous hermes"));
}

#[test]
fn bare_tc_web_extract() {
    let payload = json!({"name": "web_extract", "arguments": {"url": "https://example.org"}});
    let input = format!("<tool_call>{payload}</tool_call>");
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "web_extract");
    assert_eq!(parse_args(&calls[0])["url"], json!("https://example.org"));
}

#[test]
fn bare_tc_memory() {
    let payload = json!({"name": "memory", "arguments": {"action": "add"}});
    let input = format!("<tool_call>{payload}</tool_call>");
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "memory");
    assert_eq!(parse_args(&calls[0])["action"], json!("add"));
}

#[test]
fn bare_tc_send_message() {
    let payload = json!({"name": "send_message", "arguments": {"text": "Done!"}});
    let input = format!("<tool_call>{payload}</tool_call>");
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "send_message");
    assert_eq!(parse_args(&calls[0])["text"], json!("Done!"));
}

#[test]
fn bare_tc_kanban_schedule() {
    let payload = json!({"name": "kanban_schedule", "arguments": {"cron": "0 9 * * *"}});
    let input = format!("<tool_call>{payload}</tool_call>");
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "kanban_schedule");
    assert_eq!(parse_args(&calls[0])["cron"], json!("0 9 * * *"));
}

#[test]
fn bare_tc_patch() {
    let payload = json!({"name": "patch", "arguments": {"replace_all": false}});
    let input = format!("<tool_call>{payload}</tool_call>");
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "patch");
    assert_eq!(parse_args(&calls[0])["replace_all"], json!(false));
}

#[test]
fn bare_tc_clarify() {
    let payload = json!({"name": "clarify", "arguments": {"question": "Proceed?"}});
    let input = format!("<tool_call>{payload}</tool_call>");
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "clarify");
    assert_eq!(parse_args(&calls[0])["question"], json!("Proceed?"));
}

#[test]
fn bare_tc_delegate_task() {
    let payload = json!({"name": "delegate_task", "arguments": {"role": "researcher"}});
    let input = format!("<tool_call>{payload}</tool_call>");
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "delegate_task");
    assert_eq!(parse_args(&calls[0])["role"], json!("researcher"));
}

#[test]
fn bare_tc_browser_exec() {
    let payload = json!({"name": "browser_exec", "arguments": {"action": "navigate"}});
    let input = format!("<tool_call>{payload}</tool_call>");
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "browser_exec");
    assert_eq!(parse_args(&calls[0])["action"], json!("navigate"));
}

#[test]
fn bare_tc_computer_use() {
    let payload = json!({"name": "computer_use", "arguments": {"action": "capture"}});
    let input = format!("<tool_call>{payload}</tool_call>");
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "computer_use");
    assert_eq!(parse_args(&calls[0])["action"], json!("capture"));
}

#[test]
fn bare_tc_vision_analyze() {
    let payload = json!({"name": "vision_analyze", "arguments": {"detail": "high"}});
    let input = format!("<tool_call>{payload}</tool_call>");
    let calls = parse_tool_calls(&input).unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].function.name, "vision_analyze");
    assert_eq!(parse_args(&calls[0])["detail"], json!("high"));
}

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

#[test]
fn stray_closer_function_calls() {
    let input = format!("Clean text {}", "</function_calls>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert!(calls.is_empty());
    assert_eq!(plain, "Clean text");
}

#[test]
fn stray_closer_tool_calls() {
    let input = format!("Clean text {}", "</tool_calls>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert!(calls.is_empty());
    assert_eq!(plain, "Clean text");
}

#[test]
fn stray_closer_tool_result() {
    let input = format!("Clean text {}", "</tool_result>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert!(calls.is_empty());
    assert_eq!(plain, "Clean text");
}

#[test]
fn stray_closer_function_call() {
    let input = format!("Clean text {}", "</function_call>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert!(calls.is_empty());
    assert_eq!(plain, "Clean text");
}

#[test]
fn stray_closer_tool_call() {
    let input = format!("Clean text {}", "</tool_call>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert!(calls.is_empty());
    assert_eq!(plain, "Clean text");
}

#[test]
fn stray_closer_tool_use() {
    let input = format!("Clean text {}", "</tool_use>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert!(calls.is_empty());
    assert_eq!(plain, "Clean text");
}

#[test]
fn stray_closer_function() {
    let input = format!("Clean text {}", "</function>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert!(calls.is_empty());
    assert_eq!(plain, "Clean text");
}

#[test]
fn stray_closer_ns_tool_call() {
    let input = format!("Clean text {}", "</hermes:tool_call>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert!(calls.is_empty());
    assert_eq!(plain, "Clean text");
}

#[test]
fn stray_closer_ns_tool_use() {
    let input = format!("Clean text {}", "</antml:tool_use>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert!(calls.is_empty());
    assert_eq!(plain, "Clean text");
}

#[test]
fn stray_closer_ns_function_calls() {
    let input = format!("Clean text {}", "</ns:function_calls>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert!(calls.is_empty());
    assert_eq!(plain, "Clean text");
}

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

#[test]
fn mixed_pair_01() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<tool_call>{"name":"a","arguments":{}}</tool_call>"#, r#"<tool_use><name>b</name><arguments>{}</arguments></tool_use>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_02() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<tool_use><name>a</name><arguments>{}</arguments></tool_use>"#, r#"<tool_call>{"name":"b","arguments":{}}</tool_call>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_03() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<tool_call name="a"><argument name="x">1</argument></tool_call>"#, r#"<function_call name="b"><arguments>{}</arguments></function_call>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_04() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<function_call name="a"><arguments>{}</arguments></function_call>"#, r#"<tool_call name="b"><argument name="x">1</argument></tool_call>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_05() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<function_call><name>a</name><arguments>{}</arguments></function_call>"#, r#"<tool_call>{"name":"b","arguments":{}}</tool_call>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_06() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<tool_call>{"name":"a","arguments":{}}</tool_call>"#, r#"<function_call><name>b</name><arguments>{}</arguments></function_call>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_07() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<hermes:function_calls><invoke name="a"></invoke></hermes:function_calls>"#, r#"<tool_call>{"name":"b","arguments":{}}</tool_call>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_08() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<tool_call>{"name":"a","arguments":{}}</tool_call>"#, r#"<hermes:function_calls><invoke name="b"></invoke></hermes:function_calls>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_09() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", "```tool_call\n{\"name\":\"a\",\"arguments\":{}}\n```", r#"<tool_call>{"name":"b","arguments":{}}</tool_call>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_10() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<tool_call>{"name":"a","arguments":{}}</tool_call>"#, "```tool_call\n{\"name\":\"b\",\"arguments\":{}}\n```");
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_11() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", "```tool_call\n{\"name\":\"a\",\"arguments\":{}}\n```", r#"<tool_call name="b"><arguments>{}</arguments></tool_call>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_12() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<tool_call name="a"><arguments>{}</arguments></tool_call>"#, "```tool_call\n{\"name\":\"b\",\"arguments\":{}}\n```");
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_13() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<tool_calls>[{"name":"a","arguments":{}}]</tool_calls>"#, r#"<tool_use><name>b</name><arguments>{}</arguments></tool_use>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_14() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<tool_use><name>a</name><arguments>{}</arguments></tool_use>"#, r#"<tool_calls>[{"name":"b","arguments":{}}]</tool_calls>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_15() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<function_calls><invoke name="a"></invoke></function_calls>"#, r#"<function_call name="b"><arguments>{}</arguments></function_call>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_16() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<function_call name="a"><arguments>{}</arguments></function_call>"#, r#"<function_calls><invoke name="b"></invoke></function_calls>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_17() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<tool_call name="a"><arguments>{"x":1}</arguments></tool_call>"#, r#"<tool_use><name>b</name><arguments>{"y":2}</arguments></tool_use>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_18() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<tool_use><name>a</name><arguments>{"x":1}</arguments></tool_use>"#, r#"<tool_call name="b"><arguments>{"y":2}</arguments></tool_call>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

#[test]
fn mixed_pair_19() {
    let input = format!("Intro\n{}\nMiddle\n{}\nOutro", r#"<ns:tool_call name="a"><argument name="k">v</argument></ns:tool_call>"#, r#"<ns:function_call name="b"><arguments>{}</arguments></ns:function_call>"#);
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(calls.len(), 2, "expected 2 calls, got {:?}", calls);
    assert_eq!(calls[0].function.name, "a");
    assert_eq!(calls[1].function.name, "b");
    assert!(plain.contains("Intro"));
    assert!(plain.contains("Middle"));
    assert!(plain.contains("Outro"));
}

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

#[test]
fn repair_strict_empty_object() {
    let got = repair_json_args("{}").expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_strict_empty_array() {
    let got = repair_json_args("[]").expect("expected repair_json_args to succeed");
    assert_eq!(got, json!([]));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_strict_nested() {
    let got = repair_json_args(r#"{"a":{"b":[1,true,null,"x"]}}"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"a":{"b":[1,true,null,"x"]}}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_leading_trailing_whitespace() {
    let got = repair_json_args("  \n\t {\"k\": 1} \r\n ").expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"k": 1}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_raw_newline_in_double_quoted_string() {
    let got = repair_json_args("{\"msg\":\"hello\nworld\"}").expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"msg": "hello\nworld"}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_raw_tab_in_double_quoted_string() {
    let got = repair_json_args("{\"msg\":\"a\tb\"}").expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"msg": "a\tb"}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_raw_cr_in_double_quoted_string() {
    let got = repair_json_args("{\"msg\":\"a\rb\"}").expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"msg": "a\rb"}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_single_quoted_object() {
    let got = repair_json_args("{'a': 'b', 'c': 3}").expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"a": "b", "c": 3}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_single_quoted_with_inner_double_quote() {
    let got = repair_json_args(r#"{'msg': 'say "hi"'}"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"msg": "say \"hi\""}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_single_quoted_with_escaped_apostrophe() {
    let got = repair_json_args(r#"{'msg': 'it\'s ok'}"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"msg": "it's ok"}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_double_quoted_with_apostrophe_preserved() {
    let got = repair_json_args(r#"{"msg": "don't break", 'k': 1}"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"msg": "don't break", "k": 1}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_single_quoted_array() {
    let got = repair_json_args("['one', 'two', 'three']").expect("expected repair_json_args to succeed");
    assert_eq!(got, json!(["one", "two", "three"]));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_unquoted_simple_keys() {
    let got = repair_json_args(r#"{path: "a.rs", line: 42}"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"path": "a.rs", "line": 42}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_unquoted_underscore_and_dollar_keys() {
    let got = repair_json_args(r#"{_id: 1, $ref_name: "ok"}"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"_id": 1, "$ref_name": "ok"}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_unquoted_nested_keys() {
    let got = repair_json_args(r#"{outer: {inner_key: [1, 2]}}"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"outer": {"inner_key": [1, 2]}}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_trailing_comma_object() {
    let got = repair_json_args(r#"{"a": 1, "b": 2,}"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"a": 1, "b": 2}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_trailing_comma_array() {
    let got = repair_json_args(r#"[1, 2, 3, ]"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!([1, 2, 3]));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_trailing_comma_nested() {
    let got = repair_json_args(r#"{"a": [1, 2,], "b": {"c": 3,},}"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"a": [1, 2], "b": {"c": 3}}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_truncated_single_brace() {
    let got = repair_json_args(r#"{"a": 1"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"a": 1}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_truncated_array() {
    let got = repair_json_args(r#"[1, 2, 3"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!([1, 2, 3]));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_truncated_nested_two_levels() {
    let got = repair_json_args(r#"{"a": {"b": 2"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"a": {"b": 2}}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_truncated_nested_array_object() {
    let got = repair_json_args(r#"{"items": [{"id": 1}, {"id": 2"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"items": [{"id": 1}, {"id": 2}]}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_truncated_after_comma_in_array() {
    let got = repair_json_args(r#"{"items": [1, 2,"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"items": [1, 2]}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_combined_unquoted_single_trailing_trunc() {
    let got = repair_json_args("{cmd: 'echo hi', args: ['-n',").expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"cmd": "echo hi", "args": ["-n"]}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_comma_inside_string_not_stripped() {
    let got = repair_json_args(r#"{"text": "a,}", "n": 1,}"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"text": "a,}", "n": 1}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_colon_inside_string_not_quoted() {
    let got = repair_json_args(r#"{"url": "https://example.org", k: 2}"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"url": "https://example.org", "k": 2}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_braces_inside_string_not_miscounted() {
    let got = repair_json_args(r#"{"code": "{ [ (", "ok": true"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"code": "{ [ (", "ok": true}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_escaped_quote_inside_double_string() {
    let got = repair_json_args(r#"{"s": "a\"b",}"#).expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"s": "a\"b"}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_utf8_in_single_quoted_json() {
    let got = repair_json_args("{'stadt': 'München', 'emoji': '🦀'}").expect("expected repair_json_args to succeed");
    assert_eq!(got, json!({"stadt": "München", "emoji": "🦀"}));
    assert_eq!(repair_json_args(&got.to_string()), Some(got));
}

#[test]
fn repair_none_empty() {
    assert!(repair_json_args("").is_none(), "expected None for {:?}", "");
}

#[test]
fn repair_none_whitespace_only() {
    assert!(repair_json_args("   \n\t  ").is_none(), "expected None for {:?}", "   \n\t  ");
}

#[test]
fn repair_none_plain_english() {
    assert!(repair_json_args("hello world").is_none(), "expected None for {:?}", "hello world");
}

#[test]
fn repair_none_bad_json_bang() {
    assert!(repair_json_args("{bad json!!!}").is_none(), "expected None for {:?}", "{bad json!!!}");
}

#[test]
fn repair_none_bare_unquoted_value() {
    assert!(repair_json_args("{cmd: ls}").is_none(), "expected None for {:?}", "{cmd: ls}");
}

#[test]
fn repair_none_unclosed_single_quote() {
    assert!(repair_json_args("{'a': 'unterminated").is_none(), "expected None for {:?}", "{'a': 'unterminated");
}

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

#[test]
fn utf8_win_path_standard() {
    let payload = json!({"name": "fs_read", "arguments": {"path": r"C:\Users\dev\project\src\main.rs"}});
    let input = format!("Prüfe Datei:\n<tool_call>{payload}</tool_call>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(plain, "Prüfe Datei:");
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["path"], r"C:\Users\dev\project\src\main.rs");
}

#[test]
fn utf8_win_path_spaces_umlauts() {
    let payload = json!({"name": "fs_read", "arguments": {"path": r"C:\Users\Jürgen Müller\Dokumente\Bericht 2026.md"}});
    let input = format!("Prüfe Datei:\n<tool_call>{payload}</tool_call>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(plain, "Prüfe Datei:");
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["path"], r"C:\Users\Jürgen Müller\Dokumente\Bericht 2026.md");
}

#[test]
fn utf8_win_path_cjk() {
    let payload = json!({"name": "fs_read", "arguments": {"path": r"C:\作業\日本語ファイル\テスト.rs"}});
    let input = format!("Prüfe Datei:\n<tool_call>{payload}</tool_call>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(plain, "Prüfe Datei:");
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["path"], r"C:\作業\日本語ファイル\テスト.rs");
}

#[test]
fn utf8_win_path_korean() {
    let payload = json!({"name": "fs_read", "arguments": {"path": r"C:\프로젝트\한국어\코드.py"}});
    let input = format!("Prüfe Datei:\n<tool_call>{payload}</tool_call>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(plain, "Prüfe Datei:");
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["path"], r"C:\프로젝트\한국어\코드.py");
}

#[test]
fn utf8_win_path_arabic() {
    let payload = json!({"name": "fs_read", "arguments": {"path": r"C:\ملفات\اختبار\بيانات.json"}});
    let input = format!("Prüfe Datei:\n<tool_call>{payload}</tool_call>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(plain, "Prüfe Datei:");
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["path"], r"C:\ملفات\اختبار\بيانات.json");
}

#[test]
fn utf8_win_path_cyrillic() {
    let payload = json!({"name": "fs_read", "arguments": {"path": r"C:\Пользователи\тест\файл.txt"}});
    let input = format!("Prüfe Datei:\n<tool_call>{payload}</tool_call>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(plain, "Prüfe Datei:");
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["path"], r"C:\Пользователи\тест\файл.txt");
}

#[test]
fn utf8_win_path_emoji() {
    let payload = json!({"name": "fs_read", "arguments": {"path": r"C:\Users\dev\🚀_hermes\🦀_lib.rs"}});
    let input = format!("Prüfe Datei:\n<tool_call>{payload}</tool_call>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(plain, "Prüfe Datei:");
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["path"], r"C:\Users\dev\🚀_hermes\🦀_lib.rs");
}

#[test]
fn utf8_posix_path_umlauts_emoji() {
    let payload = json!({"name": "fs_read", "arguments": {"path": "/home/über/projekte/🌈/config.toml"}});
    let input = format!("Prüfe Datei:\n<tool_call>{payload}</tool_call>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(plain, "Prüfe Datei:");
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["path"], "/home/über/projekte/🌈/config.toml");
}

#[test]
fn utf8_mixed_script_payload() {
    let payload = json!({"name": "fs_read", "arguments": {"path": "Grüß Gott 世界 مرحبا Привет 🌍✨"}});
    let input = format!("Prüfe Datei:\n<tool_call>{payload}</tool_call>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(plain, "Prüfe Datei:");
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["path"], "Grüß Gott 世界 مرحبا Привет 🌍✨");
}

#[test]
fn utf8_quotes_and_backslashes() {
    let payload = json!({"name": "fs_read", "arguments": {"path": r#"C:\dir\sub "quoted" \end\"#}});
    let input = format!("Prüfe Datei:\n<tool_call>{payload}</tool_call>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(plain, "Prüfe Datei:");
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["path"], r#"C:\dir\sub "quoted" \end\"#);
}

#[test]
fn utf8_zero_width_and_combining() {
    let payload = json!({"name": "fs_read", "arguments": {"path": "cafe\u{0301}_na\u{00EF}ve.txt"}});
    let input = format!("Prüfe Datei:\n<tool_call>{payload}</tool_call>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(plain, "Prüfe Datei:");
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["path"], "cafe\u{0301}_na\u{00EF}ve.txt");
}

#[test]
fn utf8_long_nested_windows_path() {
    let payload = json!({"name": "fs_read", "arguments": {"path": r"D:\Workspace\Hermes_rust\crates\hermes-tools\src\tool_call_parser.rs"}});
    let input = format!("Prüfe Datei:\n<tool_call>{payload}</tool_call>");
    let (plain, calls) = separate_text_and_calls(&input);
    assert_eq!(plain, "Prüfe Datei:");
    assert_eq!(calls.len(), 1);
    assert_eq!(parse_args(&calls[0])["path"], r"D:\Workspace\Hermes_rust\crates\hermes-tools\src\tool_call_parser.rs");
}
