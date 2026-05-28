"""
dashboard/app.py — Flask application with SQLAlchemy ORM and REST API.
"""

from __future__ import annotations

import os
from collections import Counter
from datetime import datetime, date

from flask import Flask, jsonify, render_template
from flask_sqlalchemy import SQLAlchemy

# ---------------------------------------------------------------------------
# Globals (mutated by core.py)
# ---------------------------------------------------------------------------
db = SQLAlchemy()
_ids_ref = None          # SentinelIDS instance, set via set_ids()
packet_counter: int = 0  # incremented by core.py on every packet


# ---------------------------------------------------------------------------
# ORM Model
# ---------------------------------------------------------------------------
class Alert(db.Model):
    __tablename__ = "alerts"

    id          = db.Column(db.Integer, primary_key=True, autoincrement=True)
    timestamp   = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    attack_type = db.Column(db.String(50), nullable=False)
    src_ip      = db.Column(db.String(50), nullable=False)
    details     = db.Column(db.String(255), nullable=False)
    is_ml       = db.Column(db.Boolean, default=False, nullable=False)

    def to_dict(self) -> dict:
        return {
            "id":          self.id,
            "timestamp":   self.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "attack_type": self.attack_type,
            "src_ip":      self.src_ip,
            "details":     self.details,
            "is_ml":       self.is_ml,
        }


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------
def create_app() -> Flask:
    app = Flask(
        __name__,
        template_folder=os.path.join(os.path.dirname(__file__), "templates"),
    )
    db_path = os.path.abspath("sentinelids.db")
    app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{db_path}"
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    db.init_app(app)

    with app.app_context():
        db.create_all()

    # -----------------------------------------------------------------------
    # Routes
    # -----------------------------------------------------------------------

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/alerts")
    def api_alerts():
        """Return last 50 alerts, newest first."""
        alerts = (
            Alert.query
            .order_by(Alert.timestamp.desc())
            .limit(50)
            .all()
        )
        return jsonify([a.to_dict() for a in alerts])

    @app.route("/api/stats")
    def api_stats():
        """Aggregate statistics for the dashboard panels."""
        today_start = datetime.combine(date.today(), datetime.min.time())

        all_alerts = Alert.query.all()
        today_alerts = [a for a in all_alerts if a.timestamp >= today_start]

        # Attack type distribution (all time)
        type_counts: dict[str, int] = Counter(a.attack_type for a in all_alerts)

        # Top 5 attacking IPs (all time)
        ip_counter: Counter = Counter(a.src_ip for a in all_alerts)
        total_for_pct = sum(ip_counter.values()) or 1
        top_ips = [
            {"ip": ip, "count": cnt, "pct": round(cnt / total_for_pct * 100, 1)}
            for ip, cnt in ip_counter.most_common(5)
        ]

        total_today = len(today_alerts)
        ml_count  = sum(1 for a in all_alerts if a.is_ml)
        rule_count = sum(1 for a in all_alerts if not a.is_ml)

        # ML model status
        ml_status = {"trained": False, "samples": 0, "pct": 0.0}
        if _ids_ref is not None:
            det = _ids_ref.ml_detector
            ml_status = {
                "trained":  det.trained,
                "samples":  det.sample_count,
                "pct":      round(det.training_pct, 2),
            }

        return jsonify({
            "type_counts":  type_counts,
            "top_ips":      top_ips,
            "total_today":  total_today,
            "ml_count":     ml_count,
            "rule_count":   rule_count,
            "ml_status":    ml_status,
        })

    @app.route("/api/ping")
    def api_ping():
        """Lightweight heartbeat returning current packet counter."""
        return jsonify({"packets": packet_counter})

    return app


# ---------------------------------------------------------------------------
# Helper called from main.py
# ---------------------------------------------------------------------------
def set_ids(ids_instance) -> None:
    global _ids_ref
    _ids_ref = ids_instance
