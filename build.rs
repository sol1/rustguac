use pulldown_cmark::{html, Options, Parser};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::Path;

#[path = "src/doc_anchors.rs"]
mod doc_anchors;

/// Ordered list of doc files to render.
const DOC_FILES: &[&str] = &[
    "overview.md",
    "installation.md",
    "configuration.md",
    "credential-variables.md",
    "reports.md",
    "rdp-video-performance.md",
    "web-sessions.md",
    "vdi.md",
    "spice-and-proxmox.md",
    "security.md",
    "roles-and-access-control.md",
    "integrations.md",
    "netbox.md",
    "migration.md",
    "i18n.md",
    "api.md",
];

fn main() {
    println!("cargo::rerun-if-changed=docs/");

    let out_dir = std::env::var("OUT_DIR").unwrap();
    let out_path = Path::new(&out_dir).join("docs-rendered.rs");
    let mut out = fs::File::create(&out_path).expect("Failed to create docs-rendered.rs");

    writeln!(out, "pub const DOCS: &[(&str, &str, &str, &str)] = &[").unwrap();

    for filename in DOC_FILES {
        let path = Path::new("docs").join(filename);
        let md = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("cargo:warning=Could not read {}: {}", path.display(), e);
                continue;
            }
        };

        // Derive slug from filename (strip .md)
        let slug = filename.trim_end_matches(".md");

        // Extract title from first # heading
        let title = md
            .lines()
            .find(|l| l.starts_with("# "))
            .map(|l| l.trim_start_matches("# ").trim())
            .unwrap_or(slug);

        // Render markdown to HTML
        let opts =
            Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
        let parser = Parser::new_ext(&md, opts);
        // Headings get ids so links within and between docs work.
        let (events, _) = doc_anchors::with_heading_ids(parser.collect(), None);
        let mut html_output = String::new();
        html::push_html(&mut html_output, events.into_iter());

        // Escape for Rust string literal
        let escaped = html_output
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "");

        let title_escaped = title.replace('\\', "\\\\").replace('"', "\\\"");
        let source_sha256 = hex::encode(Sha256::digest(md.as_bytes()));

        writeln!(
            out,
            "    (\"{slug}\", \"{title_escaped}\", \"{escaped}\", \"{source_sha256}\"),"
        )
        .unwrap();
    }

    writeln!(out, "];").unwrap();
}
