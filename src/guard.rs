use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafetyPreset {
    /// 読む・整理するだけ（書き込み・削除・外部通信をすべて遮断）
    ReadOnly,
    /// 隔離フォルダ内での作成・編集のみ許可（推奨）
    WorkspaceOnly,
    /// 隔離フォルダ内＋明示的な確認付きで外部送信を許可
    ExternalWithConfirm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionKind {
    ReadFile {
        path: PathBuf,
    },
    WriteFile {
        path: PathBuf,
        content: String,
    },
    DeletePath {
        path: PathBuf,
    },
    ExternalSend {
        destination: String,
        payload: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardDecision {
    Allow,
    NeedsConfirmation { impact: ImpactSummary },
    Deny { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImpactSummary {
    pub files_affected: usize,
    pub sends_data_outside: bool,
    pub reversible: bool,
    pub plain_message: String,
}

#[derive(Debug, Clone)]
pub struct PolicyGuard {
    workspace_root: PathBuf,
    preset: SafetyPreset,
    estop_active: bool,
}

impl PolicyGuard {
    pub fn new(workspace_root: impl Into<PathBuf>, preset: SafetyPreset) -> Self {
        Self {
            workspace_root: normalize_lexical(&workspace_root.into()),
            preset,
            estop_active: false,
        }
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn preset(&self) -> SafetyPreset {
        self.preset
    }

    pub fn set_preset(&mut self, preset: SafetyPreset) {
        self.preset = preset;
    }

    pub fn trigger_estop(&mut self) {
        self.estop_active = true;
    }

    pub fn clear_estop(&mut self) {
        self.estop_active = false;
    }

    pub fn is_estop_active(&self) -> bool {
        self.estop_active
    }

    /// Fail-Closed の最小 4 項目ゲートを評価する。
    pub fn evaluate(&self, action: &ActionKind) -> GuardDecision {
        if self.estop_active {
            return GuardDecision::Deny {
                reason: "緊急停止が作動中のため、すべての操作を止めています。".to_string(),
            };
        }

        match action {
            ActionKind::ReadFile { path } => {
                if !self.is_inside_workspace(path) {
                    return GuardDecision::Deny {
                        reason: "選んだ作業フォルダの外にあるファイルは読み取れません。"
                            .to_string(),
                    };
                }
                GuardDecision::Allow
            }
            ActionKind::WriteFile { path, content } => {
                if !self.is_inside_workspace(path) {
                    return GuardDecision::Deny {
                        reason: "選んだ作業フォルダの外には書き込めません。".to_string(),
                    };
                }
                if self.preset == SafetyPreset::ReadOnly {
                    return GuardDecision::Deny {
                        reason: "現在は「読むだけ」モードのため、ファイルは変更できません。"
                            .to_string(),
                    };
                }
                if let Some(kind) = detect_secret(content) {
                    return GuardDecision::Deny {
                        reason: format!(
                            "秘密情報（{}）が含まれている可能性があるため保存を止めました。",
                            kind
                        ),
                    };
                }
                GuardDecision::Allow
            }
            ActionKind::DeletePath { path } => {
                if !self.is_inside_workspace(path) {
                    return GuardDecision::Deny {
                        reason: "選んだ作業フォルダの外は削除できません。".to_string(),
                    };
                }
                GuardDecision::Deny {
                    reason: "ファイルの直接削除は安全のため禁止されています。".to_string(),
                }
            }
            ActionKind::ExternalSend {
                destination,
                payload,
            } => {
                if let Some(kind) = detect_secret(payload) {
                    return GuardDecision::Deny {
                        reason: format!("秘密情報（{}）を外へ送ろうとしたため遮断しました。", kind),
                    };
                }
                match self.preset {
                    SafetyPreset::ReadOnly | SafetyPreset::WorkspaceOnly => GuardDecision::Deny {
                        reason: "現在の安全レベルでは、外部へのデータ送信を禁止しています。"
                            .to_string(),
                    },
                    SafetyPreset::ExternalWithConfirm => GuardDecision::NeedsConfirmation {
                        impact: ImpactSummary {
                            files_affected: 0,
                            sends_data_outside: true,
                            reversible: false,
                            plain_message: format!(
                                "「{}」へデータを送信しようとしています。送信後は取り消せません。",
                                destination
                            ),
                        },
                    },
                }
            }
        }
    }

    pub fn is_inside_workspace(&self, candidate: &Path) -> bool {
        let resolved = if candidate.is_absolute() {
            normalize_lexical(candidate)
        } else {
            normalize_lexical(&self.workspace_root.join(candidate))
        };
        resolved.starts_with(&self.workspace_root)
    }
}

pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn detect_secret(text: &str) -> Option<&'static str> {
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return Some("秘密鍵");
    }
    if text.contains("ghp_") || text.contains("github_pat_") {
        return Some("GitHub トークン");
    }
    if text.contains("sk-") && text.len() >= 20 {
        return Some("API キー");
    }
    if text.contains("AKIA") && text.len() >= 20 {
        return Some("クラウドアクセスキー");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_path_traversal_outside_workspace() {
        let guard = PolicyGuard::new("/tmp/safe-box", SafetyPreset::WorkspaceOnly);
        let action = ActionKind::WriteFile {
            path: PathBuf::from("../escape.txt"),
            content: "hello".to_string(),
        };
        assert!(matches!(
            guard.evaluate(&action),
            GuardDecision::Deny { .. }
        ));
    }

    #[test]
    fn allows_safe_write_inside_workspace() {
        let guard = PolicyGuard::new("/tmp/safe-box", SafetyPreset::WorkspaceOnly);
        let action = ActionKind::WriteFile {
            path: PathBuf::from("drafts/note.txt"),
            content: "こんにちは".to_string(),
        };
        assert_eq!(guard.evaluate(&action), GuardDecision::Allow);
    }

    #[test]
    fn blocks_delete_and_external_send_by_default() {
        let guard = PolicyGuard::new("/tmp/safe-box", SafetyPreset::WorkspaceOnly);
        let del = ActionKind::DeletePath {
            path: PathBuf::from("drafts/note.txt"),
        };
        assert!(matches!(guard.evaluate(&del), GuardDecision::Deny { .. }));

        let send = ActionKind::ExternalSend {
            destination: "example.invalid".to_string(),
            payload: "hello".to_string(),
        };
        assert!(matches!(guard.evaluate(&send), GuardDecision::Deny { .. }));
    }

    #[test]
    fn blocks_secrets_even_when_external_allowed() {
        let guard = PolicyGuard::new("/tmp/safe-box", SafetyPreset::ExternalWithConfirm);
        let send = ActionKind::ExternalSend {
            destination: "example.invalid".to_string(),
            payload: "token=ghp_1234567890abcdef".to_string(),
        };
        assert!(matches!(guard.evaluate(&send), GuardDecision::Deny { .. }));
    }

    #[test]
    fn estop_blocks_everything() {
        let mut guard = PolicyGuard::new("/tmp/safe-box", SafetyPreset::WorkspaceOnly);
        guard.trigger_estop();
        let read = ActionKind::ReadFile {
            path: PathBuf::from("note.txt"),
        };
        assert!(matches!(guard.evaluate(&read), GuardDecision::Deny { .. }));
    }
}
