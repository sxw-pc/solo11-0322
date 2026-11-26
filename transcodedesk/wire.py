"""Exact fixed-point pressure, integer UTC times, and enum field primitives."""
from fractions import Fraction
import re

from .model import check, choice, fields, integer, text

PRESSURE = {"Pa": 1, "kPa": 1000, "bar": 100000, "mPa": Fraction(1, 1000)}
TICKS = {"us": 1, "ms": 1000, "s": 1000000}
WIRE_LIMIT = 10**12
EPOCH_LIMIT = 10**17
RISK = ("normal", "high")
AXES = {"pressure": "Pa", "time": "us", "enum": "alternatives"}


def wire(data):
    fields(data, ("pressure", "time", "state"))
    return {"pressure": integer(data["pressure"], "pressure", -WIRE_LIMIT, WIRE_LIMIT),
            "time": integer(data["time"], "time", -WIRE_LIMIT, WIRE_LIMIT),
            "state": text(data["state"], "state", 40)}


def quantize(value, mode):
    value = Fraction(value)
    whole, rest = divmod(value.numerator, value.denominator)
    if mode == "floor":
        return whole
    if mode == "ceil":
        return whole + bool(rest)
    doubled = rest * 2
    return whole + (doubled > value.denominator or (doubled == value.denominator and whole % 2 != 0))


def rational(raw, name):
    check(type(raw) is int or (isinstance(raw, str) and re.fullmatch(r"-?\d{1,18}(?:/[1-9]\d{0,8}|\.\d{1,9})?", raw, re.ASCII)),
          "invalid_rational", field=name)
    check(not isinstance(raw, int) or abs(raw) <= EPOCH_LIMIT, "invalid_rational", field=name)
    return Fraction(raw)


def loss_records(pressure, micros, alternatives):
    return {axis: {"signed_error": str(value), "magnitude": str(abs(value)), "unit": AXES[axis]}
            for axis, value in (("pressure", pressure), ("time", micros), ("enum", alternatives))}


def external_loss(data):
    fields(data, ("pressure_pa", "time_us", "enum_alternatives"))
    pressure = rational(data["pressure_pa"], "pressure_pa")
    micros = integer(data["time_us"], "time_us", -EPOCH_LIMIT, EPOCH_LIMIT)
    alternatives = integer(data["enum_alternatives"], "enum_alternatives", 0, 99)
    return loss_records(pressure, micros, alternatives)


def transform(profile, packet, target_state):
    physical = packet["pressure"] * Fraction(PRESSURE[profile["source_unit"]])
    pressure = quantize(physical / PRESSURE[profile["target_unit"]], profile["rounding"])
    utc = profile["source_epoch"] + packet["time"] * profile["source_tick"]
    time = quantize(Fraction(utc - profile["target_epoch"], profile["target_tick"]), profile["rounding"])
    in_bounds = all(profile["target_min"] <= encoded <= profile["target_max"] for encoded in (pressure,time))
    check(in_bounds, "target_overflow", pressure=pressure, time=time)
    destination = {"pressure": pressure, "time": time, "state": target_state}
    return destination, pressure * PRESSURE[profile["target_unit"]] - physical, profile["target_epoch"] + time * profile["target_tick"] - utc


def reverse(profile, encoded, representative):
    physical = encoded["pressure"] * Fraction(PRESSURE[profile["target_unit"]])
    pressure = physical / PRESSURE[profile["source_unit"]]
    utc = profile["target_epoch"] + encoded["time"] * profile["target_tick"]
    timestamp = Fraction(utc - profile["source_epoch"], profile["source_tick"])
    if pressure.denominator != 1 or timestamp.denominator != 1:
        return None
    if abs(pressure) > WIRE_LIMIT or abs(timestamp) > WIRE_LIMIT:
        return None
    return {"pressure": int(pressure), "time": int(timestamp), "state": representative}
