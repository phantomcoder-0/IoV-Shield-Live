from pathlib import Path
import json

import joblib
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / 'iov_brain.joblib'
ENCODERS_PATH = BASE_DIR / 'iov_encoders.joblib'
NORMAL_CLASS = 11


def load_artifacts(model_path=MODEL_PATH, encoders_path=ENCODERS_PATH):
    model = joblib.load(model_path)
    encoders = joblib.load(encoders_path)
    return model, encoders


def prepare_many(rows, encoders):
    """Turn raw packet records into the numeric rows the model was trained on."""
    df = pd.DataFrame(list(rows))

    # Drop the label if it exists in simulation
    if 'class' in df.columns:
        df = df.drop(columns=['class'])

    # Encode text columns exactly like train_model.py did
    for col in df.columns:
        if not pd.api.types.is_numeric_dtype(df[col]):
            encoder = encoders.get(col)
            if encoder is None:
                raise ValueError(
                    f"No saved encoder for text column '{col}'. Run train_model.py again."
                )
            mapping = {label: index for index, label in enumerate(encoder.classes_)}
            # Unseen values get -1 so one strange packet does not stop the stream
            df[col] = df[col].map(mapping).fillna(-1).astype(int)

    return df


def prepare_features(data, encoders):
    """Turn one raw packet record into the numeric row the model was trained on."""
    return prepare_many([data], encoders)


def predict_many(model, rows, encoders):
    df = prepare_many(rows, encoders)
    feature_names = getattr(model, 'feature_names_in_', None)
    if feature_names is not None:
        df = df[list(feature_names)]
    return model.predict(df)


def predict(model, data, encoders):
    return predict_many(model, [data], encoders)[0]


def main():
    from kafka import KafkaConsumer

    print("Initializing IoV Shield...")
    model, encoders = load_artifacts()

    # Connect to the Live Stream
    consumer = KafkaConsumer('iov_network',
                             bootstrap_servers='localhost:9092',
                             value_deserializer=lambda m: json.loads(m.decode('utf-8')))

    print("SHIELD ACTIVE: Monitoring Traffic...")

    for message in consumer:
        data = message.value
        prediction = predict(model, data, encoders)

        if prediction == NORMAL_CLASS:
            print(f"Packet Allowed: [Normal] - Source: {data.get('src_bytes')}")
        else:
            print(f"!!! ALERT: ATTACK DETECTED !!! Type: {prediction}")
            print("--> ACTION: Dropping packet from Source IP.")
            print("--> ACTION: Alerting Traffic Control Center.")
            print("-" * 30)


if __name__ == '__main__':
    main()
