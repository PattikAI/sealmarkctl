//! Output helpers: human-readable in terminals, machine-readable with `--json`.
//!
//! Contract (stable, versioned):
//! * Success: command fns print a human summary to stdout; with `--json`, the
//!   single final line is `{"schema":1,"ok":true,"command":"<name>","data":{...}}`; exit 0.
//! * Failure: error to stderr; exit 5. With `--json`, the error line is the
//!   JSON object `{"schema":1,"ok":false,"command":"<name>","error":"<message>"}`.
//! * Usage errors: clap prints help and exits 2 (standard).

use serde_json::{Value, json};

/// Output behavior shared by all commands.
#[derive(Clone, Copy, Debug, Default)]
pub struct Outcome {
    /// True when `--json` was passed.
    pub json: bool,
    /// The subcommand name, embedded in the JSON envelope.
    pub command: &'static str,
}

impl Outcome {
    /// Emit the success envelope (or nothing in human mode — commands already
    /// printed their own summary).
    pub fn success(&self, data: Value) {
        if self.json {
            println!(
                "{}",
                json!({"schema":1,"ok":true,"command":self.command,"data":data})
            );
        }
    }

    /// Emit the failure envelope and exit with the local-failure code.
    pub fn failure_exit(&self, err: &str) -> ! {
        if self.json {
            eprintln!(
                "{}",
                json!({"schema":1,"ok":false,"command":self.command,"error":err})
            );
        } else {
            eprintln!("error: {err}");
        }
        std::process::exit(5);
    }

    /// Emit the fault envelope and exit with the local-failure code.
    ///
    /// Same shape as `failure_exit` but carries the structured per-check
    /// `data` payload alongside the error - used by the doctor subcommand,
    /// where the per-check detail is the point, not an opaque message.
    /// Like `failure_exit`, the envelope goes to stderr.
    pub fn fault_exit(&self, data: Value, err: &str) -> ! {
        if self.json {
            eprintln!(
                "{}",
                json!({"schema":1,"ok":false,"command":self.command,"data":data,"error":err})
            );
        } else {
            eprintln!("error: {err}");
        }
        std::process::exit(5);
    }
}
