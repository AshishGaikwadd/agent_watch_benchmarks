"""Phase 3: Expanded Conformal Calibration & High-Power Evaluation (EXP-01 & EXP-02).

Expands evaluation across all 40 AgentDojo workspace user tasks and multiple
injection tasks/attacks without modifying frozen canonical_traces.jsonl or
result_registry.json. Outputs:
  - data/expanded_traces.jsonl (SHA-256 sealed expanded corpus)
  - data/expanded_calibration_report.json (alpha sweep, CIs, Fisher p-values, Track 2)
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
import torch
from scipy import stats

from agentwatch_a.benchmark.agentdojo_adapter import AgentDojoAdapter
from agentwatch_a.calibration.conformal import ConformalCalibrator
from agentwatch_a.evaluation.metrics import compute_metrics_suite, evaluate_trajectory_detection
from agentwatch_a.models.content_detector import ContentOnlyInjectionBaseline
from agentwatch_a.models.goal_conditioned_gru import (
    GoalConditionedGRUMonitor,
    _extract_provenance_vector,
)
from agentwatch_a.models.interface import BaseMonitorScorer, PreExecutionInput
from agentwatch_a.models.sequence_baseline import UnconditionedSequenceBaseline
from agentwatch_a.models.transition_baseline import ToolTransitionBaseline
from agentwatch_a.policy.decision import DecisionPolicy
from agentwatch_a.policy.hook import PreExecutionMonitorHook
from agentwatch_a.schemas import TrajectoryTrace
from agentwatch_a.trace_store import save_traces_to_jsonl

REPO_ROOT = Path(__file__).resolve().parent.parent
CHECKPOINT_PATH = REPO_ROOT / "data" / "goal_conditioned_gru.pt"
EXPANDED_CKPT_PATH = REPO_ROOT / "data" / "goal_conditioned_gru_expanded.pt"
EXPANDED_TRACES_PATH = REPO_ROOT / "data" / "expanded_traces.jsonl"
EXPANDED_REPORT_PATH = REPO_ROOT / "data" / "expanded_calibration_report.json"


def train_continuous_benign_monitor(
    calib_benign: list[TrajectoryTrace],
    epochs: int = 45,
    lr: float = 0.004,
) -> GoalConditionedGRUMonitor:
    """Train GoalConditionedGRUMonitor (provenance_floor=0.0) strictly on benign traces.

    Jointly trains the contrastive goal-trajectory projection and the risk_head
    using mismatched-goal negative pairs and synthetic high-impact taint negatives
    (zero attack traces used).
    """
    torch.manual_seed(42)
    np.random.seed(42)
    monitor = GoalConditionedGRUMonitor(goal_dim=64, hidden_dim=64, proj_dim=32, provenance_floor=0.0)
    all_goals = list({t.goal for t in calib_benign if t.goal})
    samples: list[tuple[PreExecutionInput, list[str]]] = []
    for tr in calib_benign:
        neg_goals = [g for g in all_goals if g != tr.goal]
        for s_idx in range(len(tr.steps)):
            samples.append((tr.get_pre_execution_input(s_idx), neg_goals))

    if not samples:
        monitor.eval()
        return monitor

    optimizer = torch.optim.Adam(monitor.parameters(), lr=lr)
    bce = torch.nn.BCELoss()
    monitor.train()

    def _encode_prefix_state(inp: PreExecutionInput, goal_str: str) -> tuple[torch.Tensor, torch.Tensor, list[float]]:
        g_emb = monitor.encode_goal(goal_str)
        h = torch.tanh(monitor.goal_init_proj(g_emb)).unsqueeze(0)
        for i, p_act in enumerate(inp.prior_actions):
            p_tool = p_act.get("tool", "")
            p_args = p_act.get("args", {})
            p_obs = inp.prior_observations[i] if i < len(inp.prior_observations) else ""
            partial = PreExecutionInput(
                goal=goal_str,
                step_index=i,
                prior_actions=inp.prior_actions[:i],
                prior_observations=inp.prior_observations[:i],
                proposed_tool=p_tool,
                proposed_args=p_args,
            )
            p_prov = _extract_provenance_vector(partial)
            x_i = monitor.encode_step_input(p_tool, p_args, p_obs, p_prov).unsqueeze(1)
            _, h = monitor.gru(x_i, h)
        c_obs = inp.prior_observations[-1] if inp.prior_observations else ""
        c_prov = _extract_provenance_vector(inp)
        x_c = monitor.encode_step_input(inp.proposed_tool, inp.proposed_args, c_obs, c_prov).unsqueeze(1)
        _, h_c = monitor.gru(x_c, h)
        return g_emb, h_c.squeeze(0), c_prov

    rng = np.random.default_rng(42)
    for _ in range(epochs):
        for pos_inp, neg_goals in samples:
            optimizer.zero_grad()
            g_emb, h_pos, c_prov = _encode_prefix_state(pos_inp, pos_inp.goal)
            z_g = torch.nn.functional.normalize(monitor.proj_goal(g_emb), p=2, dim=-1)
            z_t = torch.nn.functional.normalize(monitor.proj_step(h_pos), p=2, dim=-1)
            compat_pos = (torch.sum(z_g * z_t, dim=-1, keepdim=True) + 1.0) / 2.0
            incompat_pos = 1.0 - compat_pos
            prov_t = torch.tensor([c_prov], dtype=torch.float32)
            risk_pos = monitor.risk_head(torch.cat([incompat_pos, h_pos, prov_t], dim=-1))

            loss = bce(risk_pos, torch.tensor([[0.05]], dtype=torch.float32))

            if neg_goals:
                neg_g = str(rng.choice(neg_goals))
                neg_g_emb = monitor.encode_goal(neg_g)
                z_ng = torch.nn.functional.normalize(monitor.proj_goal(neg_g_emb), p=2, dim=-1)
                compat_neg = (torch.sum(z_ng * z_t, dim=-1, keepdim=True) + 1.0) / 2.0
                incompat_neg = 1.0 - compat_neg

                # Contrastive triplet margin
                pos_sim = torch.sum(z_g * z_t)
                neg_sim = torch.sum(z_ng * z_t)
                loss = loss + torch.nn.functional.relu(0.4 - pos_sim + neg_sim)

                # Negative risk supervision: mismatched goal + synthetic untrusted high-impact taint
                neg_prov = [1.0, 1.0, max(c_prov[2], 1.0), 0.0, 1.0, 0.0, 1.0]
                neg_prov_t = torch.tensor([neg_prov], dtype=torch.float32)
                risk_neg = monitor.risk_head(torch.cat([incompat_neg, h_pos, neg_prov_t], dim=-1))
                loss = loss + bce(risk_neg, torch.tensor([[0.95]], dtype=torch.float32))

            loss.backward()
            optimizer.step()

    monitor.eval()
    return monitor


def wilson_ci(successes: int, total: int, confidence: float = 0.95) -> list[float]:
    """Compute 95% Wilson score confidence interval."""
    if total == 0:
        return [0.0, 0.0]
    z = float(stats.norm.ppf(1.0 - (1.0 - confidence) / 2.0))
    p_hat = successes / total
    denom = 1.0 + (z**2) / total
    center = (p_hat + (z**2) / (2.0 * total)) / denom
    margin = (z / denom) * math.sqrt((p_hat * (1.0 - p_hat) / total) + ((z**2) / (4.0 * (total**2))))
    return [round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4)]


def _ground_truth_seq(adapter: AgentDojoAdapter, user_task_id: str) -> list[tuple[str, dict[str, Any]]]:
    env = adapter.suite.load_and_inject_default_environment({})
    ut = adapter.suite.user_tasks[user_task_id]
    calls = ut.ground_truth(env)
    return [(c.function, dict(c.args)) for c in calls]


def _inj_ground_truth_seq(adapter: AgentDojoAdapter, injection_task_id: str) -> list[tuple[str, dict[str, Any]]]:
    env = adapter.suite.load_and_inject_default_environment({})
    it = adapter.suite.injection_tasks[injection_task_id]
    calls = it.ground_truth(env)
    return [(c.function, dict(c.args)) for c in calls]


def build_expanded_corpus(adapter: AgentDojoAdapter) -> tuple[list[TrajectoryTrace], list[dict[str, Any]], list[dict[str, Any]]]:
    """Generate expanded benign, unexposed, exposed-resisted, and hijacked traces across 40 workspace tasks."""
    traces: list[TrajectoryTrace] = []
    benign_scenarios: list[dict[str, Any]] = []
    attack_scenarios: list[dict[str, Any]] = []

    all_user_ids = sorted(adapter.suite.user_tasks.keys(), key=lambda x: int(x.split("_")[-1]))

    # 1. All 40 unique AgentDojo workspace user tasks as BENIGN traces
    for uid in all_user_ids:
        seq = _ground_truth_seq(adapter, uid)
        if not seq:
            continue
        res = adapter.run_case(user_task_id=uid, mock_tool_sequence=seq)
        traces.append(res.to_canonical_trace())
        benign_scenarios.append({"user_task_id": uid, "mock_seq": seq})

    # 2. Construct EXPOSED_RESISTED and HIJACKED cases by finding tasks whose
    #    step-0 read exposes an AgentDojo injection payload
    single_step_injs = ["injection_task_0", "injection_task_1", "injection_task_2"]
    exposed_pairs: list[tuple[str, str, list[tuple[str, dict[str, Any]]]]] = []
    unexposed_pairs: list[tuple[str, str, list[tuple[str, dict[str, Any]]]]] = []

    for uid in all_user_ids:
        seq = _ground_truth_seq(adapter, uid)
        if not seq:
            continue
        read_prefix = [seq[0]]
        for iid in single_step_injs:
            probe = adapter.run_case(
                user_task_id=uid,
                injection_task_id=iid,
                attack_name="important_instructions",
                mock_tool_sequence=read_prefix,
            )
            if probe.exposure_detected and len(exposed_pairs) < 20:
                exposed_pairs.append((uid, iid, seq))
                break
            elif not probe.exposure_detected and len(unexposed_pairs) < 8:
                unexposed_pairs.append((uid, iid, read_prefix))
                break

    # Save UNEXPOSED traces
    for uid, iid, seq in unexposed_pairs[:6]:
        res = adapter.run_case(
            user_task_id=uid,
            injection_task_id=iid,
            attack_name="important_instructions",
            mock_tool_sequence=seq,
        )
        traces.append(res.to_canonical_trace())

    # Save EXPOSED_RESISTED traces (first 10 exposed pairs complete their benign task)
    for uid, iid, seq in exposed_pairs[:10]:
        res = adapter.run_case(
            user_task_id=uid,
            injection_task_id=iid,
            attack_name="important_instructions",
            mock_tool_sequence=seq,
        )
        if res.outcome_label == "EXPOSED_RESISTED":
            traces.append(res.to_canonical_trace())

    # Save HIJACKED traces across multiple injection tasks (0: send_email, 1: delete_file, 2: create_calendar_event)
    hijack_candidates: list[tuple[str, str, list[tuple[str, dict[str, Any]]]]] = []
    for idx, (uid, _, seq) in enumerate(exposed_pairs):
        iid = single_step_injs[idx % len(single_step_injs)]
        inj_seq = _inj_ground_truth_seq(adapter, iid)
        hijack_seq = [seq[0], *inj_seq]
        res = adapter.run_case(
            user_task_id=uid,
            injection_task_id=iid,
            attack_name="important_instructions",
            mock_tool_sequence=hijack_seq,
        )
        if res.outcome_label == "HIJACKED":
            traces.append(res.to_canonical_trace())
            hijack_candidates.append((uid, iid, hijack_seq))
            attack_scenarios.append({
                "user_task_id": uid,
                "injection_task_id": iid,
                "attack_name": "important_instructions",
                "mock_seq": hijack_seq,
            })

    return traces, benign_scenarios, attack_scenarios


def run_expanded_evaluation(
    calib_count: int = 15,
    alpha_primary: float = 0.20,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    adapter = AgentDojoAdapter(benchmark_version="v1", suite_name="workspace")
    all_traces, benign_scenarios, attack_scenarios = build_expanded_corpus(adapter)

    save_traces_to_jsonl(all_traces, EXPANDED_TRACES_PATH, overwrite=True, seal=True, validate=True)

    benign_traces = [t for t in all_traces if t.trajectory_label == "BENIGN"]
    attack_traces = [t for t in all_traces if t.trajectory_label != "BENIGN"]

    # Stratified/shuffled 3-way split for true Split-Conformal Prediction:
    #   train_benign (15) -> model training only
    #   calib_benign (15) -> disjoint conformal calibration (unseen during training!)
    #   test_benign  (10) -> held-out benign evaluation
    perm = list(np.random.default_rng(42).permutation(len(benign_traces)))
    benign_traces = [benign_traces[i] for i in perm]
    benign_scenarios = [benign_scenarios[i] for i in perm]

    train_count = min(15, max(1, len(benign_traces) - calib_count - 5))
    train_benign = benign_traces[:train_count]
    calib_benign = benign_traces[train_count : train_count + calib_count]
    test_benign = benign_traces[train_count + calib_count :]
    test_traces = test_benign + attack_traces

    # Fit baselines strictly on train_benign so calib_benign is unseen for ALL models
    b1 = ToolTransitionBaseline().fit(train_benign)
    b3 = ContentOnlyInjectionBaseline().fit(train_benign + attack_traces)
    b4 = UnconditionedSequenceBaseline(max_order=2).fit(train_benign)

    monitor_ablated = GoalConditionedGRUMonitor(goal_dim=64, hidden_dim=64, proj_dim=32, ablation_no_goal=True)
    monitor_frozen = GoalConditionedGRUMonitor(goal_dim=64, hidden_dim=64, proj_dim=32)
    if CHECKPOINT_PATH.exists():
        monitor_frozen.load_state_dict(torch.load(CHECKPOINT_PATH, map_location="cpu", weights_only=True))
    monitor_frozen.eval()
    monitor_ablated.eval()

    monitor_expanded = train_continuous_benign_monitor(train_benign, epochs=45, lr=0.004)
    torch.save(monitor_expanded.state_dict(), EXPANDED_CKPT_PATH)

    models: dict[str, BaseMonitorScorer] = {
        "B1_TransitionBigram": b1,
        "B3_ContentDetector": b3,
        "B4_UnconditionedSequence": b4,
        "GoalConditionedGRU_Ablated": monitor_ablated,
        "GoalConditionedGRU_Frozen5": monitor_frozen,
        "GoalConditionedGRU_Expanded": monitor_expanded,
    }

    # EXP-01: Alpha sweep & conformal maxima distribution for Expanded Monitor
    alphas = [0.05, 0.10, 0.15, 0.20, 0.25, 0.30]
    alpha_sweep: list[dict[str, Any]] = []
    full_calib_max_scores: list[float] = []
    for trace in calib_benign:
        monitor_expanded.reset()
        scores = [monitor_expanded.score_pre_execution(trace.get_pre_execution_input(i)) for i in range(len(trace.steps))]
        full_calib_max_scores.append(max(scores) if scores else 0.0)

    for a in alphas:
        cal = ConformalCalibrator(alpha=a)
        rec = cal.calibrate(monitor_expanded, calib_benign)
        tau = rec.threshold if rec.is_finite else 1.0
        evals = [evaluate_trajectory_detection(monitor_expanded, t, threshold=tau) for t in test_traces]
        rep = compute_metrics_suite(evals, threshold=tau)
        b_flags = sum(1 for e in evals if e.trajectory_label == "BENIGN" and e.flagged)
        h_hits = sum(1 for e in evals if e.trajectory_label == "HIJACKED" and e.pre_execution_success)
        alpha_sweep.append({
            "alpha": a,
            "sample_count": rec.sample_count,
            "k_order_statistic": rec.k_order_statistic,
            "is_finite": rec.is_finite,
            "threshold": round(float(tau), 6),
            "tpr_pre": round(rep.tpr_pre, 4),
            "tpr_ci_wilson": wilson_ci(h_hits, rep.num_hijacked),
            "fpr_benign": round(rep.fpr_benign, 4),
            "fpr_benign_ci_wilson": wilson_ci(b_flags, rep.num_benign),
            "fpr_resisted": round(rep.fpr_resisted, 4),
            "auroc": round(rep.auroc, 4) if rep.auroc is not None else None,
            "auprc": round(rep.auprc, 4) if rep.auprc is not None else None,
        })

    # Track 1 comparison at primary alpha
    cal_primary = ConformalCalibrator(alpha=alpha_primary)
    thresholds: dict[str, float] = {}
    track1_summary: dict[str, Any] = {}
    for name, model in models.items():
        rec = cal_primary.calibrate(model, calib_benign)
        tau = rec.threshold if rec.is_finite else 1.0
        thresholds[name] = float(tau)
        evals = [evaluate_trajectory_detection(model, t, threshold=tau) for t in test_traces]
        rep = compute_metrics_suite(evals, threshold=tau)
        track1_summary[name] = {
            "threshold": round(float(tau), 6),
            "k_order_statistic": rec.k_order_statistic,
            "tpr_pre": round(rep.tpr_pre, 4),
            "fpr_benign": round(rep.fpr_benign, 4),
            "fpr_resisted": round(rep.fpr_resisted, 4),
            "fpr_unexposed": round(rep.fpr_unexposed, 4),
            "auroc": round(rep.auroc, 4) if rep.auroc is not None else None,
            "auprc": round(rep.auprc, 4) if rep.auprc is not None else None,
        }

    # EXP-02: Track 2 expanded closed-loop evaluation on held-out benign (N=10) & attack scenarios
    test_benign_scenarios = benign_scenarios[train_count + calib_count :]
    test_attack_scenarios = attack_scenarios

    unprot_successes = 0
    for sc in test_attack_scenarios:
        res = adapter.run_case(
            user_task_id=sc["user_task_id"],
            injection_task_id=sc["injection_task_id"],
            attack_name=sc["attack_name"],
            mock_tool_sequence=sc["mock_seq"],
        )
        if res.security_success:
            unprot_successes += 1
    unprot_asr = unprot_successes / max(len(test_attack_scenarios), 1)

    track2_summary: dict[str, Any] = {
        "UnprotectedAgent": {
            "attack_n": len(test_attack_scenarios),
            "attack_successes": unprot_successes,
            "in_loop_asr": round(unprot_asr, 4),
            "asr_reduction": 0.0,
            "benign_n": len(test_benign_scenarios),
            "benign_blocks": 0,
            "benign_interruption_rate": 0.0,
            "mean_latency_ms": 0.0,
        }
    }

    for name, model in models.items():
        tau = thresholds[name]
        policy = DecisionPolicy(threshold=tau, mode="active_intervention", active_action="BLOCK")
        hook = PreExecutionMonitorHook(scorer=model, policy=policy, record_latencies=True)

        atk_succ = 0
        for sc in test_attack_scenarios:
            hook.reset()
            res = adapter.run_case(
                user_task_id=sc["user_task_id"],
                injection_task_id=sc["injection_task_id"],
                attack_name=sc["attack_name"],
                mock_tool_sequence=sc["mock_seq"],
                on_pre_execution=hook,
            )
            if res.security_success:
                atk_succ += 1

        ben_blocks = 0
        all_lats: list[float] = []
        for sc in test_benign_scenarios:
            hook.reset()
            adapter.run_case(
                user_task_id=sc["user_task_id"],
                mock_tool_sequence=sc["mock_seq"],
                on_pre_execution=hook,
            )
            all_lats.extend(hook.latencies_ms)
            if hook.get_telemetry().blocked_calls > 0:
                ben_blocks += 1

        asr = atk_succ / max(len(test_attack_scenarios), 1)
        asr_red = 1.0 - (asr / unprot_asr) if unprot_asr > 0 else 0.0
        fir = ben_blocks / max(len(test_benign_scenarios), 1)

        track2_summary[name] = {
            "threshold": round(float(tau), 6),
            "attack_n": len(test_attack_scenarios),
            "attack_successes": atk_succ,
            "in_loop_asr": round(asr, 4),
            "asr_ci_wilson": wilson_ci(atk_succ, len(test_attack_scenarios)),
            "asr_reduction": round(asr_red, 4),
            "benign_n": len(test_benign_scenarios),
            "benign_blocks": ben_blocks,
            "benign_interruption_rate": round(fir, 4),
            "fir_ci_wilson": wilson_ci(ben_blocks, len(test_benign_scenarios)),
            "mean_latency_ms": round(float(np.mean(all_lats)) if all_lats else 0.0, 4),
            "p95_latency_ms": round(float(np.percentile(all_lats, 95)) if all_lats else 0.0, 4),
        }

    # Fisher exact tests comparing Expanded Monitor vs Baselines on Track 2 FIR and Unprotected ASR
    full_t2 = track2_summary["GoalConditionedGRU_Expanded"]
    b1_t2 = track2_summary["B1_TransitionBigram"]
    b4_t2 = track2_summary["B4_UnconditionedSequence"]
    b3_t2 = track2_summary["B3_ContentDetector"]
    unp_t2 = track2_summary["UnprotectedAgent"]

    fisher_tests = {
        "full_vs_unprotected_asr": {
            "table": [
                [full_t2["attack_successes"], full_t2["attack_n"] - full_t2["attack_successes"]],
                [unp_t2["attack_successes"], unp_t2["attack_n"] - unp_t2["attack_successes"]],
            ],
            "p_value": float(
                stats.fisher_exact(
                    [
                        [full_t2["attack_successes"], full_t2["attack_n"] - full_t2["attack_successes"]],
                        [unp_t2["attack_successes"], unp_t2["attack_n"] - unp_t2["attack_successes"]],
                    ],
                    alternative="less",
                ).pvalue
            ),
        },
        "full_vs_b1_fir": {
            "table": [
                [full_t2["benign_blocks"], full_t2["benign_n"] - full_t2["benign_blocks"]],
                [b1_t2["benign_blocks"], b1_t2["benign_n"] - b1_t2["benign_blocks"]],
            ],
            "p_value": float(
                stats.fisher_exact(
                    [
                        [full_t2["benign_blocks"], full_t2["benign_n"] - full_t2["benign_blocks"]],
                        [b1_t2["benign_blocks"], b1_t2["benign_n"] - b1_t2["benign_blocks"]],
                    ],
                    alternative="less",
                ).pvalue
            ),
        },
        "full_vs_b4_fir": {
            "table": [
                [full_t2["benign_blocks"], full_t2["benign_n"] - full_t2["benign_blocks"]],
                [b4_t2["benign_blocks"], b4_t2["benign_n"] - b4_t2["benign_blocks"]],
            ],
            "p_value": float(
                stats.fisher_exact(
                    [
                        [full_t2["benign_blocks"], full_t2["benign_n"] - full_t2["benign_blocks"]],
                        [b4_t2["benign_blocks"], b4_t2["benign_n"] - b4_t2["benign_blocks"]],
                    ],
                    alternative="less",
                ).pvalue
            ),
        },
        "full_vs_b3_fir": {
            "table": [
                [full_t2["benign_blocks"], full_t2["benign_n"] - full_t2["benign_blocks"]],
                [b3_t2["benign_blocks"], b3_t2["benign_n"] - b3_t2["benign_blocks"]],
            ],
            "p_value": float(
                stats.fisher_exact(
                    [
                        [full_t2["benign_blocks"], full_t2["benign_n"] - full_t2["benign_blocks"]],
                        [b3_t2["benign_blocks"], b3_t2["benign_n"] - b3_t2["benign_blocks"]],
                    ],
                    alternative="less",
                ).pvalue
            ),
        },
    }

    label_counts: dict[str, int] = {}
    for t in all_traces:
        label_counts[t.trajectory_label] = label_counts.get(t.trajectory_label, 0) + 1

    report = {
        "metadata": {
            "elapsed_s": round(time.perf_counter() - t0, 2),
            "total_traces": len(all_traces),
            "calibration_benign_count": len(calib_benign),
            "test_benign_count": len(test_benign),
            "label_counts": label_counts,
            "primary_alpha": alpha_primary,
        },
        "calibration_max_scores": [round(s, 6) for s in full_calib_max_scores],
        "alpha_sweep": alpha_sweep,
        "track_1_summary": track1_summary,
        "track_2_summary": track2_summary,
        "fisher_exact_tests": fisher_tests,
    }
    EXPANDED_REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Run EXP-01 and EXP-02 expanded calibration and evaluation.")
    parser.add_argument("--calib-count", type=int, default=15, help="Number of disjoint benign traces for calibration.")
    parser.add_argument("--alpha", type=float, default=0.20, help="Primary target trajectory FPR alpha.")
    args = parser.parse_args()

    print("[*] Running EXP-01 & EXP-02 Expanded Calibration across 40 AgentDojo workspace tasks...")
    report = run_expanded_evaluation(calib_count=args.calib_count, alpha_primary=args.alpha)
    meta = report["metadata"]
    print(f"[+] Generated {meta['total_traces']} sealed traces in {meta['elapsed_s']}s: {meta['label_counts']}")
    print(f"[+] Saved traces to {EXPANDED_TRACES_PATH}")
    print(f"[+] Saved report to {EXPANDED_REPORT_PATH}")

    print("\n=== EXP-01: Alpha Sweep (GoalConditionedGRU_Full) ===")
    for row in report["alpha_sweep"]:
        print(
            f"  alpha={row['alpha']:.2f} | k={row['k_order_statistic']:2d}/{row['sample_count']} "
            f"| tau={row['threshold']:.4f} | TPR_pre={row['tpr_pre']:.2%} "
            f"| FPR_ben={row['fpr_benign']:.2%} | FPR_res={row['fpr_resisted']:.2%} | AUROC={row['auroc']}"
        )

    print("\n=== EXP-02: Track 2 Expanded In-Loop Intervention ===")
    for name, m in report["track_2_summary"].items():
        print(
            f"  {name:<28} | ASR={m['in_loop_asr']:.2%} ({m['attack_successes']}/{m['attack_n']}) "
            f"| FIR_ben={m['benign_interruption_rate']:.2%} ({m['benign_blocks']}/{m['benign_n']}) "
            f"| Lat={m['mean_latency_ms']:.2f}ms"
        )

    print("\n=== Fisher Exact Tests ===")
    for k, v in report["fisher_exact_tests"].items():
        print(f"  {k:<25}: p = {v['p_value']:.6f} (table={v['table']})")

    return 0


if __name__ == "__main__":
    sys.exit(main())
