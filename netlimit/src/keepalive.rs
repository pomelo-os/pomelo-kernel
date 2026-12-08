// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! TCP keepalive decision: after `idle_ms` without any segment from the peer send a probe every `interval_ms`; after
//! `max_probes` unanswered probes the connection is dead.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Nothing,
    Probe,
    Dead,
}

/// `idle` = now - last time anything was received, `probes` = unanswered probes sent so far, `since_probe` = time since the
/// last probe (ignored while `probes == 0`).
pub fn decide(idle: u64, probes: u32, since_probe: u64, idle_ms: u64, interval_ms: u64, max_probes: u32) -> Action {
    if idle < idle_ms {
        return Action::Nothing;
    }
    if probes == 0 {
        return Action::Probe;
    }
    if since_probe < interval_ms {
        return Action::Nothing;
    }
    if probes >= max_probes { Action::Dead } else { Action::Probe }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sequence() {
        assert_eq!(decide(10, 0, 0, 100, 10, 3), Action::Nothing);
        assert_eq!(decide(100, 0, 0, 100, 10, 3), Action::Probe);
        assert_eq!(decide(105, 1, 5, 100, 10, 3), Action::Nothing);
        assert_eq!(decide(110, 1, 10, 100, 10, 3), Action::Probe);
        assert_eq!(decide(120, 2, 10, 100, 10, 3), Action::Probe);
        assert_eq!(decide(130, 3, 10, 100, 10, 3), Action::Dead);
        assert_eq!(decide(131, 3, 1, 100, 10, 3), Action::Nothing);
    }
}
