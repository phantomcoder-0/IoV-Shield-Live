"""Simulated IoV environment with normal traffic and two attacks.

The simulator models a 2 km, two-lane road with vehicles and one Road Side
Unit (RSU). Each vehicle sends V2V beacons and V2I telemetry; every message
becomes a KDD-style network flow that the trained shield model classifies.

Attack phases:
  - DDoS: compromised vehicles flood the RSU with SYN packets (neptune pattern).
  - Sybil: fake vehicle IDs send forged beacons with rejected authentication
    (ipsweep pattern).
"""
from collections import Counter
from dataclasses import dataclass, field
import argparse
import random

import iov_shield

ROAD_LENGTH_M = 2000
RSU_POSITION_M = 1000
RSU_RANGE_M = 800
NORMAL_CLASS = iov_shield.NORMAL_CLASS

VEHICLE_TYPES = ['car', 'car', 'car', 'truck', 'bus', 'emergency']

# Real KDD Cup 99 flows used as base patterns for each traffic type.
NORMAL_FLOW = {
    'duration': 0, 'protocol_type': 'tcp', 'service': 'http', 'flag': 'SF',
    'src_bytes': 181, 'dst_bytes': 5450, 'land': 0, 'wrong_fragment': 0,
    'urgent': 0, 'hot': 0, 'num_failed_logins': 0, 'logged_in': 1,
    'num_compromised': 0, 'root_shell': 0, 'su_attempted': 0, 'num_root': 0,
    'num_file_creations': 0, 'num_shells': 0, 'num_access_files': 0,
    'num_outbound_cmds': 0, 'is_host_login': 0, 'is_guest_login': 0,
    'count': 8, 'srv_count': 8, 'serror_rate': 0.0, 'srv_serror_rate': 0.0,
    'rerror_rate': 0.0, 'srv_rerror_rate': 0.0, 'same_srv_rate': 1.0,
    'diff_srv_rate': 0.0, 'srv_diff_host_rate': 0.0, 'dst_host_count': 9,
    'dst_host_srv_count': 9, 'dst_host_same_srv_rate': 1.0,
    'dst_host_diff_srv_rate': 0.0, 'dst_host_same_src_port_rate': 0.11,
    'dst_host_srv_diff_host_rate': 0.0, 'dst_host_serror_rate': 0.0,
    'dst_host_srv_serror_rate': 0.0, 'dst_host_rerror_rate': 0.0,
    'dst_host_srv_rerror_rate': 0.0,
}

# SYN flood: many half-open connections to the RSU (KDD neptune pattern).
DDOS_FLOW = {
    'duration': 0, 'protocol_type': 'tcp', 'service': 'telnet', 'flag': 'S0',
    'src_bytes': 0, 'dst_bytes': 0, 'land': 0, 'wrong_fragment': 0,
    'urgent': 0, 'hot': 0, 'num_failed_logins': 0, 'logged_in': 0,
    'num_compromised': 0, 'root_shell': 0, 'su_attempted': 0, 'num_root': 0,
    'num_file_creations': 0, 'num_shells': 0, 'num_access_files': 0,
    'num_outbound_cmds': 0, 'is_host_login': 0, 'is_guest_login': 0,
    'count': 6, 'srv_count': 5, 'serror_rate': 0.83, 'srv_serror_rate': 1.0,
    'rerror_rate': 0.0, 'srv_rerror_rate': 0.0, 'same_srv_rate': 0.83,
    'diff_srv_rate': 0.33, 'srv_diff_host_rate': 0.0, 'dst_host_count': 5,
    'dst_host_srv_count': 6, 'dst_host_same_srv_rate': 1.0,
    'dst_host_diff_srv_rate': 0.0, 'dst_host_same_src_port_rate': 0.2,
    'dst_host_srv_diff_host_rate': 0.33, 'dst_host_serror_rate': 1.0,
    'dst_host_srv_serror_rate': 0.83, 'dst_host_rerror_rate': 0.0,
    'dst_host_srv_rerror_rate': 0.0,
}

# Rejected fake beacons: many short connections refused by the RSU
# (KDD ipsweep pattern).
SYBIL_FLOW = {
    'duration': 0, 'protocol_type': 'tcp', 'service': 'private', 'flag': 'REJ',
    'src_bytes': 0, 'dst_bytes': 0, 'land': 0, 'wrong_fragment': 0,
    'urgent': 0, 'hot': 0, 'num_failed_logins': 0, 'logged_in': 0,
    'num_compromised': 0, 'root_shell': 0, 'su_attempted': 0, 'num_root': 0,
    'num_file_creations': 0, 'num_shells': 0, 'num_access_files': 0,
    'num_outbound_cmds': 0, 'is_host_login': 0, 'is_guest_login': 0,
    'count': 1, 'srv_count': 1, 'serror_rate': 0.0, 'srv_serror_rate': 0.0,
    'rerror_rate': 1.0, 'srv_rerror_rate': 1.0, 'same_srv_rate': 1.0,
    'diff_srv_rate': 0.0, 'srv_diff_host_rate': 0.0, 'dst_host_count': 9,
    'dst_host_srv_count': 1, 'dst_host_same_srv_rate': 0.11,
    'dst_host_same_src_port_rate': 0.11, 'dst_host_srv_diff_host_rate': 0.0,
    'dst_host_serror_rate': 0.0, 'dst_host_srv_serror_rate': 0.0,
    'dst_host_rerror_rate': 0.89, 'dst_host_srv_rerror_rate': 1.0,
    'dst_host_diff_srv_rate': 1.0,
}

DEFAULT_SCENARIO = [
    ('normal', 20, 'Normal traffic'),
    ('ddos', 20, 'DDoS attack: SYN flood on the RSU'),
    ('normal', 10, 'Recovery'),
    ('sybil', 20, 'Sybil attack: fake vehicle IDs send forged beacons'),
    ('normal', 10, 'Recovery'),
]


@dataclass
class Vehicle:
    vehicle_id: str
    position_m: float
    speed_mps: float
    lane: int
    vehicle_type: str = 'car'
    compromised: bool = False

    def step(self, dt, rng):
        self.speed_mps = min(max(self.speed_mps + rng.gauss(0, 0.4), 8.0), 33.0)
        self.position_m = (self.position_m + self.speed_mps * dt) % ROAD_LENGTH_M


def distance_to_rsu(position_m):
    diff = abs(position_m - RSU_POSITION_M)
    return min(diff, ROAD_LENGTH_M - diff)


def in_rsu_range(position_m):
    return distance_to_rsu(position_m) <= RSU_RANGE_M


@dataclass
class PhaseResult:
    phase: str
    start_s: int
    end_s: int
    description: str
    flows: int = 0
    normal_flows: int = 0
    normal_allowed: int = 0
    normal_blocked: int = 0
    attack_flows: int = 0
    attack_blocked: int = 0
    attack_allowed: int = 0
    predictions: Counter = field(default_factory=Counter)
    attack_samples: list = field(default_factory=list)
    false_alert_samples: list = field(default_factory=list)


class IoVSimulation:
    def __init__(self, seed=42, num_vehicles=24, num_bots=5,
                 num_fake_vehicles=40, flood_rate=30, sybil_rate=2,
                 verbose=True):
        self.rng = random.Random(seed)
        self.verbose = verbose
        self.flood_rate = flood_rate
        self.sybil_rate = sybil_rate

        self.vehicles = []
        for i in range(num_vehicles):
            self.vehicles.append(Vehicle(
                vehicle_id=f"V-{i + 1:03d}",
                position_m=self.rng.uniform(0, ROAD_LENGTH_M),
                speed_mps=self.rng.uniform(14.0, 28.0),
                lane=self.rng.choice([0, 1]),
                vehicle_type=self.rng.choice(VEHICLE_TYPES),
            ))

        bot_indices = self.rng.sample(range(num_vehicles), min(num_bots, num_vehicles))
        for index in bot_indices:
            self.vehicles[index].compromised = True

        self.fake_vehicles = []
        for i in range(num_fake_vehicles):
            self.fake_vehicles.append(Vehicle(
                vehicle_id=f"FAKE-{i + 1:03d}",
                position_m=(RSU_POSITION_M + self.rng.uniform(-300, 300)) % ROAD_LENGTH_M,
                speed_mps=self.rng.uniform(10.0, 20.0),
                lane=self.rng.choice([0, 1]),
                vehicle_type='fake',
            ))

        self.model, self.encoders = iov_shield.load_artifacts()
        self.class_names = list(self.encoders['class'].classes_)
        self.results = []

    def class_label(self, code):
        code = int(code)
        if 0 <= code < len(self.class_names):
            return self.class_names[code].rstrip('.')
        return str(code)

    def _apply_car_following(self):
        lanes = {}
        for vehicle in self.vehicles:
            lanes.setdefault(vehicle.lane, []).append(vehicle)
        for lane_vehicles in lanes.values():
            if len(lane_vehicles) < 2:
                continue
            lane_vehicles.sort(key=lambda v: v.position_m)
            count = len(lane_vehicles)
            for i, vehicle in enumerate(lane_vehicles):
                ahead = lane_vehicles[(i + 1) % count]
                gap = (ahead.position_m - vehicle.position_m) % ROAD_LENGTH_M
                if gap < 12.0:
                    vehicle.speed_mps = max(0.0, min(vehicle.speed_mps, ahead.speed_mps * 0.8))
                elif gap < 25.0:
                    vehicle.speed_mps = min(vehicle.speed_mps, ahead.speed_mps)

    def _make_flow(self, template, byte_scale=1.0):
        flow = {}
        for key, value in template.items():
            if isinstance(value, str):
                flow[key] = value
            elif isinstance(value, float):
                jittered = value * (1 + self.rng.gauss(0, 0.02))
                flow[key] = round(min(max(jittered, 0.0), 1.0), 2)
            else:
                base = value * byte_scale if key in ('src_bytes', 'dst_bytes', 'duration') else value
                jittered = base * (1 + self.rng.gauss(0, 0.05))
                flow[key] = max(0, int(round(jittered)))
        return flow

    def _flows_for_second(self, second, phase):
        # (flow, is_attack, attack_name, source_id, message, second)
        records = []

        for vehicle in self.vehicles:
            vehicle.step(1.0, self.rng)
        if phase == 'sybil':
            for fake in self.fake_vehicles:
                fake.step(1.0, self.rng)
        self._apply_car_following()

        for vehicle in self.vehicles:
            if vehicle.compromised and phase == 'ddos':
                for _ in range(self.flood_rate):
                    records.append((
                        self._make_flow(DDOS_FLOW), True, 'DDoS',
                        vehicle.vehicle_id, 'SYN flood to RSU', second,
                    ))
                continue

            # CAM broadcast to neighbours (V2V)
            records.append((
                self._make_flow(NORMAL_FLOW, 0.6), False, None,
                vehicle.vehicle_id, 'CAM broadcast (V2V)', second,
            ))
            # V2I traffic only when the vehicle is in RSU coverage
            if in_rsu_range(vehicle.position_m):
                records.append((
                    self._make_flow(NORMAL_FLOW, 1.4), False, None,
                    vehicle.vehicle_id, 'Telemetry (V2I)', second,
                ))
                if self.rng.random() < 0.2:
                    records.append((
                        self._make_flow(NORMAL_FLOW, 1.8), False, None,
                        vehicle.vehicle_id, 'Service request (V2I)', second,
                    ))

        if phase == 'sybil':
            for fake in self.fake_vehicles:
                for _ in range(self.sybil_rate):
                    records.append((
                        self._make_flow(SYBIL_FLOW), True, 'Sybil',
                        fake.vehicle_id, 'Forged beacon (fake vehicle ID)', second,
                    ))

        return records

    def run(self, scenario=None):
        if scenario is None:
            scenario = DEFAULT_SCENARIO
        self.results = []
        second = 0

        for phase, duration, description in scenario:
            result = PhaseResult(
                phase=phase, start_s=second, end_s=second + duration,
                description=description,
            )
            for _ in range(duration):
                records = self._flows_for_second(second, phase)
                flows = [record[0] for record in records]
                predictions = iov_shield.predict_many(self.model, flows, self.encoders) if flows else []
                alerts = 0

                for record, prediction in zip(records, predictions):
                    flow, is_attack, attack_name, source_id, message, flow_second = record
                    blocked = int(prediction) != NORMAL_CLASS
                    result.flows += 1
                    result.predictions[int(prediction)] += 1
                    if blocked:
                        alerts += 1

                    if is_attack:
                        result.attack_flows += 1
                        if blocked:
                            result.attack_blocked += 1
                            seen = {(s['attack'], s['source']) for s in result.attack_samples}
                            if len(result.attack_samples) < 3 and (attack_name, source_id) not in seen:
                                result.attack_samples.append({
                                    'second': flow_second, 'source': source_id,
                                    'attack': attack_name, 'message': message,
                                    'prediction': self.class_label(prediction),
                                })
                        else:
                            result.attack_allowed += 1
                    else:
                        result.normal_flows += 1
                        if blocked:
                            result.normal_blocked += 1
                            seen = {s['source'] for s in result.false_alert_samples}
                            if len(result.false_alert_samples) < 3 and source_id not in seen:
                                result.false_alert_samples.append({
                                    'second': flow_second, 'source': source_id,
                                    'message': message,
                                    'prediction': self.class_label(prediction),
                                })
                        else:
                            result.normal_allowed += 1

                if self.verbose and second % 10 == 0:
                    in_range = sum(1 for v in self.vehicles if in_rsu_range(v.position_m))
                    print(f"[t={second:>3}s] phase={phase:<6} flows/s={len(flows):>4} "
                          f"alerts/s={alerts:>4} vehicles_in_rsu_range={in_range}/{len(self.vehicles)}")
                second += 1

            self.results.append(result)
            if self.verbose:
                detected = result.attack_blocked
                print(f"--- Phase {result.phase} ({result.start_s}-{result.end_s}s): "
                      f"{result.flows} flows, {detected}/{result.attack_flows} attacks blocked, "
                      f"{result.normal_blocked} false alerts")

        return self.results


def print_summary(results):
    print()
    print("=== Detection summary ===")
    header = (f"{'Phase':<7} {'Time':<8} {'Flows':>6} {'Normal':>7} {'Attack':>7} "
              f"{'Blocked':>8} {'Missed':>7} {'False':>6}")
    print(header)
    print('-' * len(header))
    for r in results:
        time_range = f"{r.start_s}-{r.end_s}s"
        print(f"{r.phase:<7} {time_range:<8} {r.flows:>6} {r.normal_flows:>7} "
              f"{r.attack_flows:>7} {r.attack_blocked:>8} {r.attack_allowed:>7} "
              f"{r.normal_blocked:>6}")

    total_attacks = sum(r.attack_flows for r in results)
    blocked = sum(r.attack_blocked for r in results)
    normal_flows = sum(r.normal_flows for r in results)
    false_alerts = sum(r.normal_blocked for r in results)

    print()
    if total_attacks:
        print(f"Attack detection rate: {100.0 * blocked / total_attacks:.1f}% "
              f"({blocked}/{total_attacks} attack flows blocked)")
    if normal_flows:
        print(f"False alert rate on normal traffic: {100.0 * false_alerts / normal_flows:.2f}% "
              f"({false_alerts}/{normal_flows} normal flows blocked)")

    for r in results:
        for sample in r.attack_samples:
            print(f"[ALERT] t={sample['second']}s phase={r.phase} source={sample['source']} "
                  f"{sample['attack']} ({sample['message']}) -> predicted '{sample['prediction']}' -> BLOCKED")
        for sample in r.false_alert_samples:
            print(f"[FALSE ALERT] t={sample['second']}s phase={r.phase} source={sample['source']} "
                  f"{sample['message']} -> predicted '{sample['prediction']}'")


def main():
    parser = argparse.ArgumentParser(description='Simulated IoV environment with two attacks')
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--vehicles', type=int, default=24)
    parser.add_argument('--bots', type=int, default=5)
    parser.add_argument('--flood-rate', type=int, default=30,
                        help='SYN flood flows per bot per second during DDoS')
    parser.add_argument('--normal-seconds', type=int, default=20)
    parser.add_argument('--attack-seconds', type=int, default=20)
    parser.add_argument('--recovery-seconds', type=int, default=10)
    args = parser.parse_args()

    scenario = [
        ('normal', args.normal_seconds, 'Normal traffic'),
        ('ddos', args.attack_seconds, 'DDoS attack: SYN flood on the RSU'),
        ('normal', args.recovery_seconds, 'Recovery'),
        ('sybil', args.attack_seconds, 'Sybil attack: fake vehicle IDs send forged beacons'),
        ('normal', args.recovery_seconds, 'Recovery'),
    ]

    sim = IoVSimulation(seed=args.seed, num_vehicles=args.vehicles, num_bots=args.bots,
                        flood_rate=args.flood_rate)
    print(f"IoV Shield simulation | seed={args.seed} | road={ROAD_LENGTH_M}m (2 lanes) | "
          f"RSU at {RSU_POSITION_M}m, range {RSU_RANGE_M}m")
    print(f"Vehicles: {len(sim.vehicles)} ({sum(v.compromised for v in sim.vehicles)} compromised bots), "
          f"fake vehicles during Sybil: {len(sim.fake_vehicles)}")
    print('Timeline: ' + ' | '.join(f"{name} {duration}s" for name, duration, _ in scenario))
    print()

    results = sim.run(scenario)
    print_summary(results)


if __name__ == '__main__':
    main()
