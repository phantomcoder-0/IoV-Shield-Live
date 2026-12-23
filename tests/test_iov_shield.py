import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import iov_shield


def normal_row():
    """One real normal packet from KDD Cup 99."""
    return {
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


def neptune_row():
    """One real neptune attack packet from KDD Cup 99."""
    row = normal_row()
    row.update({
        'protocol_type': 'tcp', 'service': 'telnet', 'flag': 'S0',
        'src_bytes': 0, 'dst_bytes': 0, 'logged_in': 0, 'count': 16,
        'srv_count': 15, 'serror_rate': 0.94, 'srv_serror_rate': 1.0,
        'same_srv_rate': 0.94, 'diff_srv_rate': 0.12, 'dst_host_count': 15,
        'dst_host_srv_count': 16, 'dst_host_same_src_port_rate': 0.07,
        'dst_host_srv_diff_host_rate': 0.12, 'dst_host_serror_rate': 1.0,
        'dst_host_srv_serror_rate': 0.94,
    })
    return row


def test_prepare_features_uses_saved_encoders():
    _, encoders = iov_shield.load_artifacts()
    features = iov_shield.prepare_features(normal_row(), encoders)

    assert features['protocol_type'].iloc[0] == encoders['protocol_type'].transform(['tcp'])[0]
    assert features['service'].iloc[0] == encoders['service'].transform(['http'])[0]
    assert features['flag'].iloc[0] == encoders['flag'].transform(['SF'])[0]
    assert all(pd.api.types.is_numeric_dtype(features[col]) for col in features.columns)


def test_prepare_features_drops_label():
    _, encoders = iov_shield.load_artifacts()
    data = normal_row()
    data['class'] = 'normal.'
    features = iov_shield.prepare_features(data, encoders)
    assert 'class' not in features.columns


def test_prepare_features_handles_unknown_text_value():
    _, encoders = iov_shield.load_artifacts()
    data = normal_row()
    data['service'] = 'not_a_real_service'
    features = iov_shield.prepare_features(data, encoders)
    assert features['service'].iloc[0] == -1


def test_normal_packet_is_allowed():
    model, encoders = iov_shield.load_artifacts()
    prediction = iov_shield.predict(model, normal_row(), encoders)
    assert prediction == iov_shield.NORMAL_CLASS


def test_attack_packet_is_blocked():
    model, encoders = iov_shield.load_artifacts()
    prediction = iov_shield.predict(model, neptune_row(), encoders)
    assert prediction != iov_shield.NORMAL_CLASS
