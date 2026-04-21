# ================================
# IMPORT LIBRARIES
# ================================

import streamlit as st
import pandas as pd
import numpy as np
import joblib


# ================================
# LOAD TRAINED MODELS
# ================================

model = joblib.load("models/model.pkl")
scaler = joblib.load("models/scaler.pkl")
anomaly_model = joblib.load("models/anomaly.pkl")


# ================================
# PAGE CONFIG
# ================================

st.set_page_config(page_title="Cyber Threat Detection", layout="wide")

st.title("🔐 Cyber Threat Detection System")
st.write("Detect potential cyber attacks using Machine Learning")


# ================================
# SIDEBAR INPUT
# ================================

st.sidebar.header("Enter Network Details")

network_packet_size = st.sidebar.number_input("Network Packet Size", value=500)
protocol_type = st.sidebar.selectbox("Protocol Type", ["TCP", "UDP", "ICMP"])
login_attempts = st.sidebar.number_input("Login Attempts", value=2)
session_duration = st.sidebar.number_input("Session Duration", value=100.0)
encryption_used = st.sidebar.selectbox("Encryption Used", ["DES", "AES", "Unknown"])
ip_reputation_score = st.sidebar.slider("IP Reputation Score", 0.0, 1.0, 0.5)
failed_logins = st.sidebar.number_input("Failed Logins", value=0)
browser_type = st.sidebar.selectbox("Browser", ["Chrome", "Firefox", "Edge"])
unusual_time_access = st.sidebar.selectbox("Unusual Time Access", [0, 1])


# ================================
# ENCODING (MUST MATCH TRAINING)
# ================================

# Simple encoding (must match training encoding logic)
protocol_map = {"TCP": 0, "UDP": 1, "ICMP": 2}
encryption_map = {"DES": 0, "AES": 1, "Unknown": 2}
browser_map = {"Chrome": 0, "Firefox": 1, "Edge": 2}

protocol_type = protocol_map[protocol_type]
encryption_used = encryption_map[encryption_used]
browser_type = browser_map[browser_type]


# ================================
# CREATE INPUT ARRAY
# ================================

input_data = np.array([[network_packet_size, protocol_type, login_attempts,
                        session_duration, encryption_used,
                        ip_reputation_score, failed_logins,
                        browser_type, unusual_time_access]])


# ================================
# PREDICTION PIPELINE
# ================================

if st.button("Analyze Threat"):

    # Scale input
    input_scaled = scaler.transform(input_data)

    # Anomaly detection
    anomaly = anomaly_model.predict(input_scaled)
    anomaly = np.where(anomaly == -1, 1, 0)

    # Combine with features (hybrid model)
    final_input = np.hstack((input_scaled, anomaly.reshape(-1, 1)))

    # Prediction
    prediction = model.predict(final_input)[0]

    # ================================
    # RISK SCORING
    # ================================

    score = 0

    if login_attempts > 3:
        score += 2
    if failed_logins > 1:
        score += 2
    if unusual_time_access == 1:
        score += 1
    if ip_reputation_score < 0.5:
        score += 2
    if anomaly[0] == 1:
        score += 3

    # Risk Level
    if score >= 5:
        risk = "High Risk"
        alert = "Immediate Action Required"
    elif score >= 2:
        risk = "Medium Risk"
        alert = "Monitor Activity"
    else:
        risk = "Low Risk"
        alert = "Normal Activity"

    # ================================
    # DISPLAY RESULTS
    # ================================

    st.subheader("Results")

    if prediction == 1:
        st.error("Attack Detected!")
    else:
        st.success("Normal Traffic")

    st.write(f"**Risk Level:** {risk}")
    st.write(f"**Alert:** {alert}")