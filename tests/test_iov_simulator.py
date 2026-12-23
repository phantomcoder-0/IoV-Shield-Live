import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import iov_simulator


def test_simulation_detects_both_attacks():
    sim = iov_simulator.IoVSimulation(seed=7, verbose=False)
    results = sim.run([
        ('normal', 3, 'Normal traffic'),
        ('ddos', 3, 'DDoS attack'),
        ('normal', 2, 'Recovery'),
        ('sybil', 3, 'Sybil attack'),
    ])
    normal = results[0]
    ddos = results[1]
    sybil = results[3]

    assert normal.normal_flows > 0
    assert normal.normal_blocked == 0

    assert ddos.attack_flows > 0
    assert ddos.attack_blocked / ddos.attack_flows >= 0.95

    assert sybil.attack_flows > 0
    assert sybil.attack_blocked / sybil.attack_flows >= 0.95


def test_vehicles_move_and_stay_on_road():
    sim = iov_simulator.IoVSimulation(seed=1, verbose=False)
    before = [v.position_m for v in sim.vehicles]
    for vehicle in sim.vehicles:
        vehicle.step(1.0, sim.rng)
    after = [v.position_m for v in sim.vehicles]

    assert before != after
    assert all(0 <= v.position_m < iov_simulator.ROAD_LENGTH_M for v in sim.vehicles)


def test_simulation_is_deterministic_with_seed():
    first = iov_simulator.IoVSimulation(seed=11, verbose=False)
    second = iov_simulator.IoVSimulation(seed=11, verbose=False)
    report_a = first.run([('normal', 2, 'Normal'), ('ddos', 2, 'DDoS')])
    report_b = second.run([('normal', 2, 'Normal'), ('ddos', 2, 'DDoS')])

    assert [(r.flows, r.attack_blocked, r.normal_blocked) for r in report_a] == \
           [(r.flows, r.attack_blocked, r.normal_blocked) for r in report_b]
