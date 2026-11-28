//! Launch helpers (port of upstream `pm/launch.py`). Upstream's launcher
//! installs platform trust into SSL before importing the PM closure; in the
//! fork the HTTPS client is reqwest with native roots, so that step is a no-op
//! seam. What remains: running a command under a composed environment.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

/// The result of launching a process under a PM-composed environment.
#[derive(Debug)]
pub struct LaunchResult {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Run `program` with `args` in the composed `env` (upstream `Runner.run`).
/// The working directory defaults to `cwd`.
pub fn run(
    program: &Path,
    args: &[String],
    env: &BTreeMap<String, String>,
    cwd: Option<&Path>,
) -> Result<LaunchResult, String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    if let Some(cwd) = cwd {
        cmd.current_dir(cwd);
    }
    // Replace the environment wholesale (upstream semantics: the composed env
    // is complete; PATH already carries everything needed).
    cmd.env_clear();
    for (key, value) in env {
        cmd.env(key, value);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("cannot launch {}: {e}", program.display()))?;
    Ok(LaunchResult {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

/// The command line a launch would use (for `hermes pm env --print-cmd` style output).
pub fn describe(program: &Path, args: &[String]) -> String {
    let mut parts = vec![program.to_string_lossy().into_owned()];
    parts.extend(args.iter().cloned());
    parts.join(" ")
}

/// The worker entry point a steward wrapper would exec (upstream `launch.main`):
/// in the fork this is just the composed environment plus the target command.
pub fn worker_command(program: &Path, args: &[String]) -> Vec<String> {
    let mut out = vec![program.to_string_lossy().into_owned()];
    out.extend(args.iter().cloned());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn run_under_composed_env_is_honest() {
        // A command that prints its environment: proves env_clear + injection.
        let mut env = BTreeMap::new();
        env.insert(
            "PATH".to_string(),
            std::env::var("PATH").unwrap_or_default(),
        );
        env.insert("PM_TEST_MARKER".to_string(), "visible".to_string());

        #[cfg(windows)]
        let (program, args) = (
            "cmd.exe",
            vec!["/c".to_string(), "echo %PM_TEST_MARKER%".to_string()],
        );
        #[cfg(not(windows))]
        let (program, args) = (
            "/bin/sh",
            vec!["-c".to_string(), "printenv PM_TEST_MARKER".to_string()],
        );

        let result = run(Path::new(program), &args, &env, None).unwrap();
        assert_eq!(result.status, 0);
        assert!(
            result.stdout.contains("visible"),
            "marker visible: {:?}",
            result.stdout
        );
    }

    #[test]
    fn describe_and_worker_command() {
        let program = PathBuf::from("/usr/bin/python3");
        let args = vec!["-m".to_string(), "http.server".to_string()];
        assert_eq!(describe(&program, &args), "/usr/bin/python3 -m http.server");
        assert_eq!(
            worker_command(&program, &args),
            vec!["/usr/bin/python3", "-m", "http.server"]
        );
    }
}
