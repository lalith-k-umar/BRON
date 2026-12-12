from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import numpy as np

from .modsim.models import CompartmentModel, SIRModel, outbreak_ratio
from .modsim.network import HostNetwork
from .modsim.params import CveIndex, host_susceptibility


def apply_patches(network: Dict[str, float], patched_cpes: Iterable[str]) -> Dict[str, float]:
    patched = set(patched_cpes)
    return {cpe: count for cpe, count in network.items() if cpe not in patched}


def patch_network(network: Dict[str, float], patched_cpes: List[str]) -> Dict[str, float]:
    return apply_patches(network, patched_cpes)


class ModSimEnvironment:
    """Scores one attacker/defender pairing with a mathematical mod-sim.

    score(attacker CAPECs, defender patched CPEs) -> float. Attacker maximizes, defender minimizes.
    BRON enters only through `capec_cache` (CAPEC -> CVE/CPE/CVSS rows), which sets each
    host's susceptibility; the compartment model turns that into a score.
    """

    def __init__(
        self,
        network: HostNetwork,
        capec_cache: Mapping[str, Iterable[Mapping]],
        model: Optional[CompartmentModel] = None,
        score_scale: float = 10.0,
        combine: str = "max",
    ):
        self.network = network
        self.index = CveIndex(capec_cache, score_scale=score_scale)
        self.model = model if model is not None else SIRModel()
        self.combine = combine
        self._memo: Dict[Tuple[Tuple[str, ...], Tuple[str, ...]], float] = {}
        self._ratio_memo: Dict[Tuple[Tuple[str, ...], Tuple[str, ...]], float] = {}

    def susceptibility(self, capec_ids: Sequence[str], patched_cpes: Sequence[str] = ()) -> np.ndarray:
        return host_susceptibility(
            self.network, self.index, capec_ids, patched_cpes, combine=self.combine
        )

    def score(self, capec_ids: Sequence[str], patched_cpes: Sequence[str] = ()) -> float:
        key = (tuple(sorted(set(capec_ids))), tuple(sorted(set(patched_cpes))))
        if key not in self._memo:
            p = self.susceptibility(capec_ids, patched_cpes)
            self._memo[key] = self.model.score(self.network, p)
        return self._memo[key]

    def outbreak_ratio(self, capec_ids: Sequence[str], patched_cpes: Sequence[str] = ()) -> float:
        params = self.model.params()
        beta0, delta = params.get("beta0"), params.get("delta")
        if beta0 is None or delta is None:
            return float("nan")
        key = (tuple(sorted(set(capec_ids))), tuple(sorted(set(patched_cpes))))
        if key not in self._ratio_memo:
            p = self.susceptibility(capec_ids, patched_cpes)
            self._ratio_memo[key] = outbreak_ratio(self.network, p, beta0, delta)
        return self._ratio_memo[key]

    def generation_metrics(self, attack_actions, defense_actions) -> Dict[str, float]:
        """Mean outbreak ratio over all attacker x defender pairings of a generation."""
        ratios = [
            self.outbreak_ratio(atk, dfn) for atk in attack_actions for dfn in defense_actions
        ]
        finite = [r for r in ratios if np.isfinite(r)]
        return {"mean_outbreak_ratio": float(np.mean(finite)) if finite else float("nan")}

    def describe(self) -> Dict[str, object]:
        return {
            "model": self.model.name,
            "params": self.model.params(),
            "susceptibility": self.combine,
            "network": self.network.to_dict(),
        }
