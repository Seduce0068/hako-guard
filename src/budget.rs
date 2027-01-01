#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetGuard {
    daily_run_limit: u32,
    runs_used: u32,
    daily_yen_limit: u32,
    yen_used: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetStatus {
    Allowed {
        remaining_runs: u32,
        remaining_yen: u32,
    },
    Exhausted {
        reason: String,
    },
}

impl BudgetGuard {
    pub fn new(daily_run_limit: u32, daily_yen_limit: u32) -> Self {
        Self {
            daily_run_limit,
            runs_used: 0,
            daily_yen_limit,
            yen_used: 0,
        }
    }

    pub fn check(&self, estimated_yen: u32) -> BudgetStatus {
        if self.runs_used >= self.daily_run_limit {
            return BudgetStatus::Exhausted {
                reason: "本日の利用回数上限に達したため停止しました。".to_string(),
            };
        }
        if self.yen_used.saturating_add(estimated_yen) > self.daily_yen_limit {
            return BudgetStatus::Exhausted {
                reason: "本日の上限予算を超えるため実行を止めました。".to_string(),
            };
        }
        BudgetStatus::Allowed {
            remaining_runs: self.daily_run_limit - self.runs_used,
            remaining_yen: self.daily_yen_limit - self.yen_used,
        }
    }

    /// 正常完了時のみ消費を記録する（エラー時は呼ばない＝回数保護）。
    pub fn record_success(&mut self, spent_yen: u32) {
        self.runs_used = self.runs_used.saturating_add(1);
        self.yen_used = self.yen_used.saturating_add(spent_yen);
    }

    pub fn remaining_runs(&self) -> u32 {
        self.daily_run_limit.saturating_sub(self.runs_used)
    }

    pub fn remaining_yen(&self) -> u32 {
        self.daily_yen_limit.saturating_sub(self.yen_used)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_run_and_cost_limits_fail_closed() {
        let mut budget = BudgetGuard::new(2, 100);
        assert!(matches!(budget.check(40), BudgetStatus::Allowed { .. }));
        budget.record_success(40);
        assert_eq!(budget.remaining_runs(), 1);
        assert_eq!(budget.remaining_yen(), 60);

        assert!(matches!(budget.check(70), BudgetStatus::Exhausted { .. }));
        budget.record_success(50);
        assert!(matches!(budget.check(1), BudgetStatus::Exhausted { .. }));
    }
}
