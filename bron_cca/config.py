CCA_CONFIG = {
    "n_generations": 40,
    "population_size": 10,
    "mutation_probability": 0.1,
    "crossover_probability": 0.8,
    "elite_size": 0,
    "tournament_size": 2,
    "n_runs": 5,
}


# Fitness environment. "sir" = network malware-propagation mod-sim; "cvss" = original CVSS sum.
MODSIM_CONFIG = {
    "environment": "sir",
    # beta0 * lambda_max(A diag(p)) / delta is the outbreak ratio; these defaults put it
    # around 2-6 on the synthetic network (about 6 if every host is fully exploitable),
    # instead of ~40 with the old beta0=0.3, delta=0.05, so the score does not saturate.
    "beta0": 0.1,
    "delta": 0.2,
    # "max": host vulnerability = strongest reachable CVE; "independent": 1 - prod(1 - e_c).
    "susceptibility": "max",
    # Prefer CPEs with a concrete version when sampling the network.
    "prefer_versioned_cpes": True,
    "horizon": 20,
    "n_workstations": 16,
    "n_subnets": 3,
    "n_servers": 4,
    "cpes_per_host": 3,
    "workstation_value": 1.0,
    "server_value": 5.0,
    "network_seed": 0,
}


def get_modsim_config():
    return dict(MODSIM_CONFIG)


def get_config():
    return dict(CCA_CONFIG)
