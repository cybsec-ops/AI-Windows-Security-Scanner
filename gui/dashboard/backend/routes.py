from flask import Blueprint, jsonify
import os
import json
import subprocess


routes = Blueprint("routes",__name__)


LOG_DIR = "../../../logs"


@routes.route("/scan")

def scan():

    subprocess.Popen(["python","main.py"])

    return jsonify({"status":"scan started"})


@routes.route("/fullscan")

def fullscan():

    subprocess.Popen(["python","main.py"])

    return jsonify({"status":"full scan started"})


@routes.route("/alerts")

def alerts():

    path = os.path.join(LOG_DIR,"alerts.json")


    if not os.path.exists(path):

        return jsonify([])


    with open(path) as f:

        data = f.readlines()


    return jsonify([json.loads(x) for x in data])


@routes.route("/quarantine")

def quarantine():

    folder = "../../../quarantine"


    if not os.path.exists(folder):

        return jsonify([])


    return jsonify(os.listdir(folder))