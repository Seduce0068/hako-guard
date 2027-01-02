//! シェル補完スクリプト生成（bash / zsh / fish）。
//!
//! 依存ゼロ・静的出力のみ。CLI の主要サブコマンド/オプションを補完対象として提供する。

/// サポートするシェル名一覧。
pub const SUPPORTED_SHELLS: &[&str] = &["bash", "zsh", "fish"];

/// 指定シェル向けの補完スクリプトを返す。
///
/// 未知のシェル名は明確なエラーを返す。
pub fn render(shell: &str) -> Result<String, String> {
    match shell {
        "bash" => Ok(bash_script()),
        "zsh" => Ok(zsh_script()),
        "fish" => Ok(fish_script()),
        "" => Err(format!(
            "シェル名を指定してください（対応: {}）",
            SUPPORTED_SHELLS.join(", ")
        )),
        other => Err(format!(
            "未対応のシェルです: {other}（対応: {}）",
            SUPPORTED_SHELLS.join(", ")
        )),
    }
}

fn bash_script() -> String {
    r#"# bash completion for hako-guard
_hako_guard_completions() {
  local cur prev words cword
  _init_completion || return

  local subcommands="status undo serve snapshot restore snapshots diff log run budget check support-bundle init doctor completions help"
  local global_opts="--help -h"
  local preset_vals="readonly read-only workspace workspace-only external external-with-confirm"

  if [[ ${cword} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${subcommands}" -- "${cur}") )
    return 0
  fi

  local cmd="${words[1]}"
  case "${cmd}" in
    status)
      COMPREPLY=( $(compgen -W "--workspace --help -h" -- "${cur}") )
      ;;
    undo)
      COMPREPLY=( $(compgen -W "--workspace --help -h" -- "${cur}") )
      ;;
    serve)
      COMPREPLY=( $(compgen -W "--workspace --port --help -h" -- "${cur}") )
      ;;
    snapshot)
      local snap_sub="diff restore verify prune"
      if [[ ${cword} -eq 2 ]]; then
        COMPREPLY=( $(compgen -W "${snap_sub} --help -h" -- "${cur}") )
        return 0
      fi
      case "${words[2]}" in
        diff)
          COMPREPLY=( $(compgen -W "--workspace --file --help -h" -- "${cur}") )
          ;;
        restore)
          COMPREPLY=( $(compgen -W "--workspace --file --dry-run --help -h" -- "${cur}") )
          ;;
        verify)
          COMPREPLY=( $(compgen -W "--workspace --help -h" -- "${cur}") )
          ;;
        prune)
          COMPREPLY=( $(compgen -W "--max-bytes --keep-min --dry-run --help -h" -- "${cur}") )
          ;;
      esac
      ;;
    restore)
      COMPREPLY=( $(compgen -W "--file --dry-run --help -h" -- "${cur}") )
      ;;
    snapshots|diff)
      COMPREPLY=( $(compgen -W "--file --help -h" -- "${cur}") )
      ;;
    log)
      if [[ ${cword} -eq 2 ]]; then
        COMPREPLY=( $(compgen -W "verify --limit --file --help -h" -- "${cur}") )
        return 0
      fi
      if [[ "${words[2]}" == "verify" ]]; then
        COMPREPLY=( $(compgen -W "--file --json --help -h" -- "${cur}") )
      else
        COMPREPLY=( $(compgen -W "--limit --file --help -h" -- "${cur}") )
      fi
      ;;
    run)
      COMPREPLY=( $(compgen -W "--workspace --timeout --auto-rollback --max-output-bytes --allow-env --help -h --" -- "${cur}") )
      ;;
    budget)
      if [[ ${cword} -eq 2 ]]; then
        COMPREPLY=( $(compgen -W "status --help -h" -- "${cur}") )
        return 0
      fi
      COMPREPLY=( $(compgen -W "--workspace --file --warn-pct --critical-pct --json --help -h" -- "${cur}") )
      ;;
    check)
      if [[ "${prev}" == "--preset" ]]; then
        COMPREPLY=( $(compgen -W "${preset_vals}" -- "${cur}") )
        return 0
      fi
      COMPREPLY=( $(compgen -W "--workspace --preset --path --cmd --text --json --help -h" -- "${cur}") )
      ;;
    support-bundle|support)
      COMPREPLY=( $(compgen -W "--workspace --out --help -h" -- "${cur}") )
      ;;
    init)
      COMPREPLY=( $(compgen -W "--dir --force --help -h" -- "${cur}") )
      ;;
    doctor)
      COMPREPLY=( $(compgen -W "--dir --help -h" -- "${cur}") )
      ;;
    completions)
      COMPREPLY=( $(compgen -W "bash zsh fish --help -h" -- "${cur}") )
      ;;
    help)
      COMPREPLY=( $(compgen -W "${subcommands}" -- "${cur}") )
      ;;
    *)
      COMPREPLY=( $(compgen -W "${global_opts}" -- "${cur}") )
      ;;
  esac
}
complete -F _hako_guard_completions hako-guard
"#.to_string()
}

fn zsh_script() -> String {
    r#"#compdef hako-guard

_hako_guard() {
  local -a subcommands
  subcommands=(
    'status:状態の要約を表示'
    'undo:最新スナップショットへ安全に戻す'
    'serve:ローカルUIを起動'
    'snapshot:スナップショット操作'
    'restore:スナップショットから復元'
    'snapshots:スナップショット一覧'
    'diff:スナップショット差分'
    'log:監査ログ操作'
    'run:コマンドをガード付きで実行'
    'budget:予算状態を確認'
    'check:ガード判定を確認'
    'support-bundle:診断バンドルを出力'
    'init:設定を初期化'
    'doctor:設定を診断'
    'completions:シェル補完スクリプトを生成'
    'help:使い方を表示'
  )

  _arguments -C \
    '1:command:->command' \
    '*::arg:->args'

  case $state in
    command)
      _describe -t commands 'hako-guard command' subcommands
      ;;
    args)
      case $words[1] in
        status|undo)
          _arguments '--workspace[ワークスペース]:dir:_files -/' '--help[ヘルプ]' '-h[ヘルプ]'
          ;;
        serve)
          _arguments '--workspace[ワークスペース]:dir:_files -/' '--port[ポート]:port:' '--help[ヘルプ]' '-h[ヘルプ]'
          ;;
        snapshot)
          local -a snap_sub
          snap_sub=('diff:差分を表示' 'restore:復元する' 'verify:検証する' 'prune:整理する')
          _arguments '1:subcommand:((diff\:"差分" restore\:"復元" verify\:"検証" prune\:"整理"))' '*::arg:->snap'
          case $state in
            snap)
              case $words[1] in
                diff) _arguments '--workspace[ワークスペース]:dir:_files -/' '*--file[対象ファイル]:file:_files' ;;
                restore) _arguments '--workspace[ワークスペース]:dir:_files -/' '*--file[対象ファイル]:file:_files' '--dry-run[ドライラン]' ;;
                verify) _arguments '--workspace[ワークスペース]:dir:_files -/' ;;
                prune) _arguments '--max-bytes[上限バイト]:bytes:' '--keep-min[最小保持数]:count:' '--dry-run[ドライラン]' ;;
              esac
              ;;
          esac
          ;;
        restore)
          _arguments '*--file[対象ファイル]:file:_files' '--dry-run[ドライラン]'
          ;;
        snapshots)
          _arguments '*:workspace:_files -/'
          ;;
        diff)
          _arguments '*--file[対象ファイル]:file:_files'
          ;;
        log)
          _arguments '1:subcommand:((verify\:"検証"))' '--limit[件数]:limit:' '--file[監査ログ]:file:_files' '--json[JSON出力]'
          ;;
        run)
          _arguments '--workspace[ワークスペース]:dir:_files -/' '--timeout[秒]:sec:' '--auto-rollback[自動ロールバック]' '--max-output-bytes[出力上限]:bytes:' '*--allow-env[許可する環境変数]:name:' '--[コマンド区切り]'
          ;;
        budget)
          _arguments '1:subcommand:((status\:"状態"))' '--workspace[ワークスペース]:dir:_files -/' '--file[状態ファイル]:file:_files' '--warn-pct[警告%]:pct:' '--critical-pct[危険%]:pct:' '--json[JSON出力]'
          ;;
        check)
          _arguments '--workspace[ワークスペース]:dir:_files -/' '--preset[プリセット]:preset:(readonly read-only workspace workspace-only external external-with-confirm)' '--path[対象パス]:path:_files' '--cmd[コマンド]:command:' '--text[テキスト]:text:' '--json[JSON出力]'
          ;;
        support-bundle|support)
          _arguments '--workspace[ワークスペース]:dir:_files -/' '--out[出力先]:file:_files'
          ;;
        init)
          _arguments '--dir[ディレクトリ]:dir:_files -/' '--force[上書き]'
          ;;
        doctor)
          _arguments '--dir[ディレクトリ]:dir:_files -/'
          ;;
        completions)
          _arguments '1:shell:(bash zsh fish)'
          ;;
      esac
      ;;
  esac
}

_hako_guard "$@"
"#.to_string()
}

fn fish_script() -> String {
    r#"# fish completion for hako-guard

function __hako_guard_needs_command
    set -l cmd (commandline -opc)
    test (count $cmd) -eq 1
end

function __hako_guard_using_subcommand
    set -l cmd (commandline -opc)
    if test (count $cmd) -lt 2
        return 1
    end
    for i in $argv
        if test $cmd[2] = $i
            return 0
        end
    end
    return 1
end

complete -c hako-guard -f

# subcommands
complete -c hako-guard -n __hako_guard_needs_command -a status -d '状態の要約を表示'
complete -c hako-guard -n __hako_guard_needs_command -a undo -d '最新スナップショットへ安全に戻す'
complete -c hako-guard -n __hako_guard_needs_command -a serve -d 'ローカルUIを起動'
complete -c hako-guard -n __hako_guard_needs_command -a snapshot -d 'スナップショット操作'
complete -c hako-guard -n __hako_guard_needs_command -a restore -d 'スナップショットから復元'
complete -c hako-guard -n __hako_guard_needs_command -a snapshots -d 'スナップショット一覧'
complete -c hako-guard -n __hako_guard_needs_command -a diff -d 'スナップショット差分'
complete -c hako-guard -n __hako_guard_needs_command -a log -d '監査ログ操作'
complete -c hako-guard -n __hako_guard_needs_command -a run -d 'コマンドをガード付きで実行'
complete -c hako-guard -n __hako_guard_needs_command -a budget -d '予算状態を確認'
complete -c hako-guard -n __hako_guard_needs_command -a check -d 'ガード判定を確認'
complete -c hako-guard -n __hako_guard_needs_command -a support-bundle -d '診断バンドルを出力'
complete -c hako-guard -n __hako_guard_needs_command -a init -d '設定を初期化'
complete -c hako-guard -n __hako_guard_needs_command -a doctor -d '設定を診断'
complete -c hako-guard -n __hako_guard_needs_command -a completions -d 'シェル補完スクリプトを生成'
complete -c hako-guard -n __hako_guard_needs_command -a help -d '使い方を表示'

# status / undo
complete -c hako-guard -n '__hako_guard_using_subcommand status undo' -l workspace -d 'ワークスペース' -r

# serve
complete -c hako-guard -n '__hako_guard_using_subcommand serve' -l workspace -d 'ワークスペース' -r
complete -c hako-guard -n '__hako_guard_using_subcommand serve' -l port -d 'ポート' -r

# snapshot
complete -c hako-guard -n '__hako_guard_using_subcommand snapshot' -a 'diff restore verify prune'
complete -c hako-guard -n '__hako_guard_using_subcommand snapshot' -l workspace -d 'ワークスペース' -r
complete -c hako-guard -n '__hako_guard_using_subcommand snapshot' -l file -d '対象ファイル' -r
complete -c hako-guard -n '__hako_guard_using_subcommand snapshot' -l dry-run -d 'ドライラン'
complete -c hako-guard -n '__hako_guard_using_subcommand snapshot' -l max-bytes -d '上限バイト' -r
complete -c hako-guard -n '__hako_guard_using_subcommand snapshot' -l keep-min -d '最小保持数' -r

# restore
complete -c hako-guard -n '__hako_guard_using_subcommand restore' -l file -d '対象ファイル' -r
complete -c hako-guard -n '__hako_guard_using_subcommand restore' -l dry-run -d 'ドライラン'

# diff
complete -c hako-guard -n '__hako_guard_using_subcommand diff' -l file -d '対象ファイル' -r

# log
complete -c hako-guard -n '__hako_guard_using_subcommand log' -a 'verify'
complete -c hako-guard -n '__hako_guard_using_subcommand log' -l limit -d '件数' -r
complete -c hako-guard -n '__hako_guard_using_subcommand log' -l file -d '監査ログ' -r
complete -c hako-guard -n '__hako_guard_using_subcommand log' -l json -d 'JSON出力'

# run
complete -c hako-guard -n '__hako_guard_using_subcommand run' -l workspace -d 'ワークスペース' -r
complete -c hako-guard -n '__hako_guard_using_subcommand run' -l timeout -d '秒' -r
complete -c hako-guard -n '__hako_guard_using_subcommand run' -l auto-rollback -d '自動ロールバック'
complete -c hako-guard -n '__hako_guard_using_subcommand run' -l max-output-bytes -d '出力上限' -r
complete -c hako-guard -n '__hako_guard_using_subcommand run' -l allow-env -d '許可する環境変数' -r

# budget
complete -c hako-guard -n '__hako_guard_using_subcommand budget' -a 'status'
complete -c hako-guard -n '__hako_guard_using_subcommand budget' -l workspace -d 'ワークスペース' -r
complete -c hako-guard -n '__hako_guard_using_subcommand budget' -l file -d '状態ファイル' -r
complete -c hako-guard -n '__hako_guard_using_subcommand budget' -l warn-pct -d '警告%' -r
complete -c hako-guard -n '__hako_guard_using_subcommand budget' -l critical-pct -d '危険%' -r
complete -c hako-guard -n '__hako_guard_using_subcommand budget' -l json -d 'JSON出力'

# check
complete -c hako-guard -n '__hako_guard_using_subcommand check' -l workspace -d 'ワークスペース' -r
complete -c hako-guard -n '__hako_guard_using_subcommand check' -l preset -d 'プリセット' -r -a 'readonly read-only workspace workspace-only external external-with-confirm'
complete -c hako-guard -n '__hako_guard_using_subcommand check' -l path -d '対象パス' -r
complete -c hako-guard -n '__hako_guard_using_subcommand check' -l cmd -d 'コマンド' -r
complete -c hako-guard -n '__hako_guard_using_subcommand check' -l text -d 'テキスト' -r
complete -c hako-guard -n '__hako_guard_using_subcommand check' -l json -d 'JSON出力'

# support-bundle
complete -c hako-guard -n '__hako_guard_using_subcommand support-bundle support' -l workspace -d 'ワークスペース' -r
complete -c hako-guard -n '__hako_guard_using_subcommand support-bundle support' -l out -d '出力先' -r

# init / doctor
complete -c hako-guard -n '__hako_guard_using_subcommand init' -l dir -d 'ディレクトリ' -r
complete -c hako-guard -n '__hako_guard_using_subcommand init' -l force -d '上書き'
complete -c hako-guard -n '__hako_guard_using_subcommand doctor' -l dir -d 'ディレクトリ' -r

# completions
complete -c hako-guard -n '__hako_guard_using_subcommand completions' -a 'bash zsh fish'
"#.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_supports_bash_zsh_fish() {
        for shell in SUPPORTED_SHELLS {
            let script = render(shell).unwrap_or_else(|e| panic!("{shell}: {e}"));
            assert!(!script.trim().is_empty(), "{shell} should not be empty");
        }
    }

    #[test]
    fn render_rejects_unknown_shell() {
        let err = render("powershell").unwrap_err();
        assert!(err.contains("未対応のシェル"));
        assert!(err.contains("powershell"));
        assert!(err.contains("bash"));
        assert!(err.contains("zsh"));
        assert!(err.contains("fish"));
        let err_empty = render("").unwrap_err();
        assert!(err_empty.contains("シェル名を指定してください"));
    }

    #[test]
    fn bash_completion_covers_major_commands_and_options() {
        let script = render("bash").unwrap();
        for token in [
            "status",
            "undo",
            "serve",
            "snapshot",
            "restore",
            "snapshots",
            "diff",
            "log",
            "run",
            "budget",
            "check",
            "support-bundle",
            "init",
            "doctor",
            "completions",
            "--workspace",
            "--preset",
            "--json",
            "--dry-run",
            "--timeout",
            "--max-bytes",
        ] {
            assert!(script.contains(token), "bash missing {token}");
        }
        assert!(script.contains("complete -F _hako_guard_completions hako-guard"));
    }

    #[test]
    fn zsh_completion_covers_major_commands_and_options() {
        let script = render("zsh").unwrap();
        assert!(script.starts_with("#compdef hako-guard"));
        for token in [
            "status",
            "undo",
            "serve",
            "snapshot",
            "restore",
            "snapshots",
            "diff",
            "log",
            "run",
            "budget",
            "check",
            "support-bundle",
            "init",
            "doctor",
            "completions",
            "--workspace",
            "--preset",
            "--json",
            "--dry-run",
        ] {
            assert!(script.contains(token), "zsh missing {token}");
        }
        assert!(script.contains("_hako_guard"));
    }

    #[test]
    fn fish_completion_covers_major_commands_and_options() {
        let script = render("fish").unwrap();
        for token in [
            "complete -c hako-guard",
            "status",
            "undo",
            "serve",
            "snapshot",
            "restore",
            "snapshots",
            "diff",
            "log",
            "run",
            "budget",
            "check",
            "support-bundle",
            "init",
            "doctor",
            "completions",
            "-l workspace",
            "-l preset",
            "-l json",
            "-l dry-run",
        ] {
            assert!(script.contains(token), "fish missing {token}");
        }
    }
}
