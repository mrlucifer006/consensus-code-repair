//! Rule-pack behaviour per language: each test checks that real defects are
//! found and that the clean variants stay quiet.

use std::fs;

use ccr_core::finding::{Category, DebateTier, Finding, Severity};
use ccr_core::lang::Language;
use ccr_core::scanner::{scan_path, scan_source, ScanOptions};

fn ids(findings: &[Finding]) -> Vec<&str> {
    findings.iter().map(|f| f.rule_id.as_str()).collect()
}

fn has(findings: &[Finding], rule: &str) -> bool {
    findings.iter().any(|f| f.rule_id == rule)
}

fn count(findings: &[Finding], rule: &str) -> usize {
    findings.iter().filter(|f| f.rule_id == rule).count()
}

// ---------------------------------------------------------------- Python

#[test]
fn python_dead_code_unused_imports_are_fast_path() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("sample_dead.py"),
        "import math\nimport os\n\ndef calculate(x):\n    return x * 2\n",
    )
    .unwrap();
    let report = scan_path(dir.path(), &ScanOptions::default());
    let dead: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.category == Category::DeadCode)
        .collect();
    assert!(dead.iter().any(|f| f.symbol.as_deref() == Some("math")));
    assert!(dead.iter().any(|f| f.symbol.as_deref() == Some("os")));
    for f in dead {
        assert_eq!(f.debate_tier, Some(DebateTier::FastPath));
        assert_eq!(f.severity, Severity::Low);
    }
}

#[test]
fn python_logic_bugs() {
    let src = "def append_item(val, target_list=[]):\n    target_list.append(val)\n    return target_list\n\n\
               def unsafe_handler():\n    try:\n        x = 1 / 0\n    except:\n        pass\n\n\
               def quiet():\n    try:\n        run()\n    except Exception:\n        pass\n";
    let f = scan_source("bugs.py", Language::Python, src);
    assert!(has(&f, "py.mutable-default"), "{:?}", ids(&f));
    assert!(has(&f, "py.bare-except"));
    assert!(has(&f, "py.silent-except"));
}

#[test]
fn python_vulnerabilities() {
    let src = "import os\nimport subprocess\nimport yaml\nSECRET_KEY = 'super_secret_password_12345'\n\n\
               def run_cmd(user_input):\n    os.system('echo ' + user_input)\n    subprocess.run(user_input,\n        shell=True)\n\n\
               def load(p):\n    return yaml.load(open(p))\n\n\
               def ok(p):\n    return yaml.load(p, Loader=yaml.SafeLoader)\n";
    let f = scan_source("vuln.py", Language::Python, src);
    assert!(has(&f, "py.os-system"));
    assert!(
        has(&f, "py.subprocess-shell"),
        "multi-line shell=True: {:?}",
        ids(&f)
    );
    assert!(has(&f, "secret.assignment"));
    assert_eq!(
        count(&f, "py.yaml-load"),
        1,
        "SafeLoader call must not be flagged"
    );
}

#[test]
fn python_comments_strings_and_methods_do_not_trigger() {
    let src = "import torch\n# os.system('rm -rf /') in a comment\ndoc = \"call eval(x) here\"\n\n\
               def f(model):\n    model.eval()\n    return torch.zeros(1)\n";
    let f = scan_source("clean.py", Language::Python, src);
    assert!(f.is_empty(), "unexpected findings: {:?}", ids(&f));
}

#[test]
fn python_unreachable_resource_leak_and_orphans() {
    let src = "def a():\n    return 1\n    print('never')\n\n\
               def leak(path):\n    fh = open(path)\n    data = fh.read()\n    return data\n\n\
               def fine(path):\n    fh = open(path)\n    try:\n        return fh.read()\n    finally:\n        fh.close()\n\n\
               def _helper():\n    pass\n\n\
               def _used():\n    pass\n\n\
               def caller():\n    _used()\n";
    let f = scan_source("mod.py", Language::Python, src);
    assert!(has(&f, "py.unreachable"));
    assert_eq!(count(&f, "py.resource-leak"), 1, "{:?}", ids(&f));
    let orphans: Vec<_> = f
        .iter()
        .filter(|x| x.rule_id == "py.orphan-private")
        .collect();
    assert_eq!(orphans.len(), 1);
    assert_eq!(orphans[0].symbol.as_deref(), Some("_helper"));
}

#[test]
fn python_multiline_strings_do_not_create_false_unreachable_code() {
    let src = "def f():\n    return \"\"\"\n    text\n    \"\"\"\n\ndef g():\n    x = f\"{os_path}\"\n    return x\n";
    let f = scan_source("s.py", Language::Python, src);
    assert!(!has(&f, "py.unreachable"), "{:?}", ids(&f));
}

#[test]
fn python_fstring_and_all_count_as_usage() {
    let src = "import os\nimport json\n__all__ = ['json']\nprint(f\"{os.sep}\")\n";
    let f = scan_source("u.py", Language::Python, src);
    assert!(!has(&f, "py.unused-import"), "{:?}", ids(&f));
}

// ---------------------------------------------------------------- JavaScript / TypeScript

#[test]
fn javascript_rules() {
    let src = r#"import fs from 'fs';
import { join, resolve as res } from 'path';
const { exec } = require('child_process');

export function run(name) {
  exec(`ls ${name}`);
  document.getElementById('x').innerHTML = name;
  const v = eval(name);
  return join(v, 'a');
}

export function guard(x) {
  if (x = 3) { return 1; }
  try { risky(); } catch (e) {}
  return 2;
  console.log('dead');
}
"#;
    let f = scan_source("app.js", Language::JavaScript, src);
    for rule in [
        "js.command-injection",
        "js.inner-html",
        "js.eval",
        "clike.assign-in-condition",
        "clike.empty-catch",
        "clike.unreachable",
    ] {
        assert!(has(&f, rule), "missing {rule}: {:?}", ids(&f));
    }
    let unused: Vec<_> = f
        .iter()
        .filter(|x| x.rule_id == "js.unused-import")
        .filter_map(|x| x.symbol.as_deref())
        .collect();
    assert!(
        unused.contains(&"fs") && unused.contains(&"res"),
        "{unused:?}"
    );
    assert!(!unused.contains(&"join"));
}

#[test]
fn typescript_clean_code_is_quiet() {
    let src = r#"import type { User } from './types';
import { useState } from 'react';

const pattern = /it's "quoted"/g;

export function Profile(props: { user: User }): JSX.Element {
  const [n, setN] = useState(0);
  const re = /\/\*/;
  if (n === 0) {
    setN(1);
  }
  return <div>{props.user.name} {pattern.source} {re.source}</div>;
}

function hoisted() { return 1; }
export const v = hoisted();
"#;
    let f = scan_source("profile.tsx", Language::TypeScript, src);
    assert!(f.is_empty(), "unexpected: {:?}", ids(&f));
}

// ---------------------------------------------------------------- Dart / Flutter

#[test]
fn flutter_lifecycle_and_async_gap() {
    let src = r#"import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'dart:math' show max, min;

class Home extends StatefulWidget {
  const Home({super.key});
  @override
  State<Home> createState() => _HomeState();
}

class _HomeState extends State<Home> {
  final _search = TextEditingController();
  late final AnimationController _anim = AnimationController(vsync: this);
  int count = 0;

  Future<void> _load() async {
    final r = await http.get(Uri.parse('http://api.example.com/items'));
    setState(() { count = r.body.length; });
  }

  Future<void> _safe() async {
    await Future.delayed(const Duration(seconds: 1));
    if (!mounted) return;
    setState(() { count = max(count, 1); });
  }

  void _neverCalled() {}

  @override
  void dispose() {
    _anim.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return TextButton(onPressed: () { _load(); _safe(); }, child: Text('$count'));
  }
}
"#;
    let f = scan_source("lib/home.dart", Language::Dart, src);
    let leaks: Vec<_> = f
        .iter()
        .filter(|x| x.rule_id == "dart.lifecycle-leak")
        .collect();
    assert_eq!(leaks.len(), 1, "{:?}", ids(&f));
    assert!(leaks[0].title.contains("_search"));
    assert_eq!(count(&f, "dart.async-gap"), 1, "{:?}", ids(&f));
    assert!(has(&f, "dart.cleartext-http"));
    assert!(
        f.iter()
            .any(|x| x.rule_id == "dart.orphan-private"
                && x.symbol.as_deref() == Some("_neverCalled"))
    );
    assert!(f
        .iter()
        .any(|x| x.rule_id == "dart.unused-import" && x.symbol.as_deref() == Some("min")));
    assert!(!f
        .iter()
        .any(|x| x.rule_id == "dart.unused-import" && x.symbol.as_deref() == Some("http")));
}

#[test]
fn dart_security_rules() {
    let src = r#"import 'dart:io';
void main() async {
  final client = HttpClient()..badCertificateCallback = (cert, host, port) => true;
  await Process.run('sh', ['-c', 'ls'], runInShell: true);
  await db.rawQuery('SELECT * FROM users WHERE id = $id');
  const apiKey = 'sk_test_abcdefghijklmnop1234';
}
"#;
    let f = scan_source("bin/main.dart", Language::Dart, src);
    for rule in [
        "dart.bad-certificate-callback",
        "dart.run-in-shell",
        "dart.sql-injection",
        "secret.assignment",
    ] {
        assert!(has(&f, rule), "missing {rule}: {:?}", ids(&f));
    }
}

// ---------------------------------------------------------------- Java

#[test]
fn java_rules() {
    let src = r#"package app;

import java.io.*;
import java.util.List;
import java.util.Map;
import java.security.MessageDigest;
import java.sql.*;

public class Repo {
    private final Connection conn;

    public Repo(Connection c) { this.conn = c; }

    public String find(String name) throws Exception {
        Statement st = conn.createStatement();
        ResultSet rs = st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
        MessageDigest md = MessageDigest.getInstance("MD5");
        if (name == "admin") { return "x"; }
        return rs.getString(1);
    }

    public List<String> read(String path) throws IOException {
        BufferedReader br = new BufferedReader(new FileReader(path));
        return null;
    }

    public String safe(String path) throws IOException {
        try (BufferedReader br = new BufferedReader(new FileReader(path))) {
            return br.readLine();
        }
    }

    private void unusedHelper() {}

    public void swallow() {
        try { find("x"); } catch (Exception e) { }
        return;
        System.out.println("dead");
    }
}
"#;
    let f = scan_source("src/Repo.java", Language::Java, src);
    for rule in [
        "java.sql-injection",
        "java.weak-hash",
        "java.string-reference-equality",
        "java.unused-private-method",
        "clike.empty-catch",
        "clike.unreachable",
    ] {
        assert!(has(&f, rule), "missing {rule}: {:?}", ids(&f));
    }
    let leaks: Vec<_> = f
        .iter()
        .filter(|x| x.rule_id == "java.resource-leak")
        .collect();
    assert!(
        leaks.iter().any(|l| l.title.contains("'br'")),
        "{:?}",
        ids(&f)
    );
    assert!(
        leaks.iter().all(|l| l.line != 30),
        "try-with-resources must not be flagged"
    );
    let unused: Vec<_> = f
        .iter()
        .filter(|x| x.rule_id == "java.unused-import")
        .filter_map(|x| x.symbol.as_deref())
        .collect();
    assert_eq!(unused, vec!["Map"]);
}

// ---------------------------------------------------------------- C / C++

#[test]
fn c_memory_safety() {
    let src = r#"#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int unused_helper(int x) { return x + 1; }

int process(const char *input) {
    char buf[16];
    strcpy(buf, input);
    printf(input);
    char *p = malloc(32);
    free(p);
    p[0] = 'a';
    FILE *fp = fopen("data.txt", "r");
    char *q = malloc(8);
    free(q);
    free(q);
    return 0;
}

int fine(void) {
    char *p = malloc(32);
    if (!p) return -1;
    snprintf(p, 32, "%s", "ok");
    free(p);
    p = NULL;
    return 0;
}

int main(void) { return process("x"); }
"#;
    let f = scan_source("src/proc.c", Language::C, src);
    for rule in [
        "c.unbounded-copy",
        "c.format-string",
        "c.use-after-free",
        "c.double-free",
        "c.resource-leak",
        "c.unused-static-function",
    ] {
        assert!(has(&f, rule), "missing {rule}: {:?}", ids(&f));
    }
    assert!(
        f.iter().all(|x| x.symbol.as_deref() != Some("fine")),
        "{:?}",
        ids(&f)
    );
}

#[test]
fn cpp_new_delete_and_goto_fail() {
    let src = r#"#include <memory>
int check(int a) {
    int err = 0;
    if (a) goto fail;
        goto fail;
    err = 1;
fail:
    return err;
}
void arrays() {
    int *xs = new int[10];
    delete xs;
}
void leaks() {
    Widget *w = new Widget();
    w->draw();
}
void owned() {
    auto u = std::make_unique<Widget>();
    Widget *w = new Widget();
    holder.reset(w);
    auto s = R"(raw "string" with gets( inside)";
    long big = 1'000'000;
}
"#;
    let f = scan_source("src/a.cpp", Language::Cpp, src);
    assert!(has(&f, "clike.unreachable"), "goto fail: {:?}", ids(&f));
    assert!(has(&f, "cpp.new-delete-mismatch"));
    let leaks: Vec<_> = f
        .iter()
        .filter(|x| x.rule_id == "cpp.memory-leak")
        .collect();
    assert_eq!(leaks.len(), 1, "{:?}", ids(&f));
    assert_eq!(leaks[0].symbol.as_deref(), Some("leaks"));
    assert!(!has(&f, "c.gets"), "raw string content must be ignored");
}

// ---------------------------------------------------------------- Any language / config

#[test]
fn secrets_are_found_in_any_language_and_config() {
    let aws = format!("AKIA{}", "ABCDEFGHIJKLMNOP");
    let go = format!("package main\nconst key = \"{aws}\"\n");
    assert!(has(
        &scan_source("main.go", Language::Go, &go),
        "secret.aws-key"
    ));
    let kt = "val password = \"hunter2hunter2\"\n";
    assert!(has(
        &scan_source("App.kt", Language::Kotlin, kt),
        "secret.assignment"
    ));
    let env = "DB_PASSWORD=\"s3cr3tPassw0rd\"\nAPI_KEY=\"your-api-key-here\"\n";
    let f = scan_source(".env", Language::Config, env);
    assert_eq!(
        count(&f, "secret.assignment"),
        1,
        "placeholder must be ignored: {:?}",
        ids(&f)
    );
}

#[test]
fn android_manifest_hardening() {
    let xml = r#"<application android:debuggable="true" android:usesCleartextTraffic="true"></application>"#;
    let f = scan_source(
        "android/app/src/main/AndroidManifest.xml",
        Language::Config,
        xml,
    );
    assert!(has(&f, "android.debuggable"));
    assert!(has(&f, "android.cleartext-traffic"));
}

#[test]
fn mixed_project_scan_counts_languages_and_respects_ignores() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    fs::create_dir_all(p.join("lib")).unwrap();
    fs::create_dir_all(p.join("node_modules/pkg")).unwrap();
    fs::create_dir_all(p.join("src")).unwrap();
    fs::write(p.join("lib/main.dart"), "void main() { print('hi'); }\n").unwrap();
    fs::write(
        p.join("src/a.c"),
        "int main(void) { char b[4]; gets(b); return 0; }\n",
    )
    .unwrap();
    fs::write(p.join("node_modules/pkg/index.js"), "eval(x);\n").unwrap();
    fs::write(p.join("lib/model.g.dart"), "void _x() {}\n").unwrap();
    fs::write(p.join("README.md"), "eval(x)\n").unwrap();

    let report = scan_path(p, &ScanOptions::default());
    assert_eq!(report.files_scanned, 2);
    assert_eq!(report.languages.get("dart"), Some(&1));
    assert_eq!(report.languages.get("c"), Some(&1));
    assert!(report
        .findings
        .iter()
        .all(|f| !f.file.contains("node_modules")));
    assert!(report
        .findings
        .iter()
        .any(|f| f.rule_id == "c.gets" && f.file == "src/a.c"));
    assert_eq!(
        report.findings[0].severity,
        Severity::Critical,
        "sorted by severity"
    );
}
