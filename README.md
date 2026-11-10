\# IoV-Shield-Live



Real-time DDoS attack detection for the Internet of Vehicles (IoV).



Connected cars talk to each other and to servers over the network, and a DDoS flood can choke that traffic. This project streams network packets through Kafka, scores each one with a trained machine learning model, and flags anything that looks like an attack — as it happens, not after the fact.



\## The three parts



\- traffic\_producer.py — plays the role of live traffic. It reads network data from kdd.csv and streams every row to a Kafka topic called iov\_network, printing a status update every 100 packets.

\- iov\_shield.py — the shield. It listens to iov\_network, feeds each packet to the trained model, lets normal traffic pass, and drops anything predicted as an attack.

\- train\_model.py — the trainer. It encodes the dataset, trains a Random Forest classifier, and saves the model as iov\_brain.joblib.



The trained model is already in the repo, so you can run the whole pipeline without training anything yourself.



\## How detection works



\- The model was trained on the KDD Cup 99 network intrusion dataset — 41 features per packet, like duration, protocol type, bytes sent, and error rates.

\- Class 11 means normal traffic.

\- Any other class the model predicts is treated as an attack: the packet is dropped and an alert goes out.



\## Tech stack



\- Python

\- Apache Kafka + Zookeeper (traffic streaming)

\- scikit-learn Random Forest (attack classification)

\- pandas and NumPy (data handling)

\- Joblib (model saving and loading)

\- Docker Compose (Kafka setup in one command)



\## Getting started



1\. Start Kafka and Zookeeper with the included docker-compose.yml:



&#x20;  docker-compose up -d



&#x20;  Kafka runs on localhost:9092, which is exactly what the scripts expect.



2\. Train the model (optional) — the repo already includes a trained iov\_brain.joblib. If you want to retrain it:



&#x20;  python train\_model.py



3\. Start streaming traffic:



&#x20;  python traffic\_producer.py



4\. Start the shield in another terminal:



&#x20;  python iov\_shield.py



Packets now flow through Kafka and the shield makes a decision on each one: allow, or block and alert.



\## Libraries you need



&#x20;  pip install kafka-python pandas numpy scikit-learn joblib



\## Notes



\- KDD Cup 99 is an old dataset, but it's still the standard playground for intrusion-detection demos.

\- Keep the producer and the shield running at the same time so the shield actually has traffic to watch.

