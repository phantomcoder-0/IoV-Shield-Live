# IoV-Shield-Live

This project watches the network of connected cars and finds attacks.

Cars on the road talk to each other and to a station next to the road. A bad person can flood that network, so real messages cannot get through. This project looks at each packet and decides: let it pass, or block it and raise an alert.

## What is in this folder

- `iov_simulator.py` - builds a small fake road with moving cars, one road-side station, and two attacks. It shows how well the shield catches them. You can run this right away. It does not need Docker or Kafka.
- `iov_shield.py` - the shield. It reads packets from a Kafka topic, asks the trained model if a packet is safe, and blocks packets that look like an attack.
- `traffic_producer.py` - sends old network data from `kdd.csv` to Kafka, one row at a time.
- `train_model.py` - trains the model from `kdd.csv` and saves it.
- `iov_brain.joblib` - the trained model. It is already in the repo.
- `iov_encoders.joblib` - small lookup tables that turn words like `tcp` into numbers. The model needs them. They are already in the repo.
- `tests/` - small tests that check the code.
- `docker-compose.yml` - starts Kafka and Zookeeper. You need this only for the live stream part.

## What you need first

You need Python 3. Then run:

```
pip install pandas numpy scikit-learn joblib kafka-python pytest
```

## Run the easy demo (no setup)

```
python iov_simulator.py
```

The demo makes a 2 km road with two lanes and 24 vehicles: cars, trucks, buses, and one emergency vehicle. The vehicles move forward and slow down when they get close to the car in front. One road-side station (called RSU) sits in the middle of the road. It can hear vehicles within 800 m.

Every second, each vehicle sends a small "here I am" message. Vehicles near the station also send speed data and ask for services. Each message becomes one packet record with 41 fields, and the model says if it is normal or an attack.

The demo runs this timeline:

1. 0-20 s: normal traffic.
2. 20-40 s: a **DDoS attack**. Five hacked vehicles send a storm of fake connection requests to the station. This is like many people calling one phone number at the same time. The model calls this `neptune`.
3. 40-50 s: normal traffic again.
4. 50-70 s: a **Sybil attack**. Forty fake vehicles use fake names and send fake "here I am" messages. The station rejects them. The model calls this `ipsweep`.
5. 70-80 s: normal traffic again.

At the end you get a table like this:

```
Phase   Time      Flows  Normal  Attack  Blocked  Missed  False
---------------------------------------------------------------
normal  0-20s       971     971       0        0       0      0
ddos    20-40s     3753     753    3000     3000       0      0
normal  40-50s      490     490       0        0       0      0
sybil   50-70s     2558     958    1600     1600       0      0
normal  70-80s      449     449       0        0       0      0

Attack detection rate: 100.0% (4600/4600 attack flows blocked)
False alert rate on normal traffic: 0.00% (0/3621 normal flows blocked)
```

"Blocked" means the shield stopped the attack packet. "Missed" means an attack packet got through. "False" means the shield blocked a normal packet by mistake.

You can change the demo with these options: `--seed`, `--vehicles`, `--bots`, `--flood-rate`, `--normal-seconds`, `--attack-seconds`, `--recovery-seconds`. For example:

```
python iov_simulator.py --vehicles 30 --bots 6 --attack-seconds 15
```

## Run the live stream with Kafka

This part is old and needs `kdd.csv`, which is not in the repo. Put `kdd.csv` in this folder first.

1. Start Kafka and Zookeeper:

```
docker-compose up -d
```

Kafka runs on `localhost:9092`.

2. Start the traffic sender:

```
python traffic_producer.py
```

3. Open a second terminal and start the shield:

```
python iov_shield.py
```

Now every packet goes through Kafka. The shield prints "Packet Allowed" for normal traffic, or an alert for an attack.

## How the shield knows

The model was trained on old network data called KDD Cup 99. Each packet has 41 fields, like how long it lasted, the protocol, the number of bytes sent, and error rates.

- The model predicts class 11 for normal traffic. The shield lets it pass.
- Any other class means an attack. The shield blocks it and raises an alert.

You do not need to train the model yourself. If you want to train it again, put `kdd.csv` in this folder and run:

```
python train_model.py
```

This saves a new model and new text-to-number tables.

## Run the tests

```
pytest tests
```

## Notes

- KDD Cup 99 is an old data set, but it is still good for learning how attack detection works.
- In the Kafka stream, keep the sender and the shield running at the same time. The shield needs traffic to watch.
