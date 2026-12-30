//! Checks a GitHub Release notes Markdown file with the same parser the App
//! uses (DESIGN §142), printing the exact titles shown in the UI and failing
//! if none can be extracted or any title is too long for a single panel line.
//!
//! Usage:
//!   cargo run --manifest-path core/Cargo.toml --example check-release-notes -- <file|->

use alwaysconnect_core::update_check::{check_release_notes, RECOMMENDED_TITLE_CHARS};
use std::io::Read;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 1 || args[0] == "-h" || args[0] == "--help" {
        eprintln!("用法：check-release-notes <发布说明文件 | ->");
        std::process::exit(2);
    }
    let text = if args[0] == "-" {
        let mut buf = String::new();
        if let Err(err) = std::io::stdin().read_to_string(&mut buf) {
            eprintln!("读取标准输入失败：{err}");
            std::process::exit(1);
        }
        buf
    } else {
        match std::fs::read_to_string(&args[0]) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("读取 {} 失败：{err}", args[0]);
                std::process::exit(1);
            }
        }
    };

    let report = check_release_notes(&text);
    if report.titles.is_empty() {
        eprintln!("错误：未提取到任何更新提示标题。");
        eprintln!("请确认文档包含「### 主要变化」小节，且每条使用「- **一句话标题**：详细说明」格式。");
        std::process::exit(1);
    }

    println!("共提取到 {} 条标题（面板显示前 3 条，设置页显示前 5 条）：", report.titles.len());
    for (idx, (title, len)) in report.titles.iter().enumerate() {
        let mark = if *len > RECOMMENDED_TITLE_CHARS { " [过长]" } else { "" };
        println!("  {}. {}（{} 字）{}", idx + 1, title, len, mark);
    }

    if !report.too_long.is_empty() {
        eprintln!(
            "错误：有 {} 条标题超过建议上限 {} 字（面板单行会被截断），请精简。",
            report.too_long.len(),
            RECOMMENDED_TITLE_CHARS
        );
        std::process::exit(1);
    }
}
