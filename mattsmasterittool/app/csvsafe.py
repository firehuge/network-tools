"""Spreadsheet formula-injection guard for every CSV export.

A device name, software title or ticket text that begins with = + - @ (or a tab / carriage return) is run as a formula when the CSV is opened
in Excel or LibreOffice. Agents, scanners and imported files feed those fields, so an attacker who controls one of them could plant a formula.
Text cells that start with one of those characters get a leading apostrophe (shown by spreadsheets as plain text); real numbers pass through
untouched. Installed once at start-up by replacing csv.writer, which csv.DictWriter also uses, so every present and future export is covered.
"""
import csv

_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")
_orig_writer = csv.writer

def safe_cell(v):
    if isinstance(v, str) and v and v[0] in _TRIGGERS:
        try:
            float(v.replace(",", ""))
            return v          # an ordinary number such as -3.5 or +12
        except ValueError:
            return "'" + v
    return v

class _SafeWriter:
    def __init__(self, inner):
        self._w = inner
    def writerow(self, row):
        return self._w.writerow([safe_cell(c) for c in row])
    def writerows(self, rows):
        for r in rows:
            self.writerow(r)
    def __getattr__(self, name):
        return getattr(self._w, name)

def writer(*a, **kw):
    return _SafeWriter(_orig_writer(*a, **kw))

def install():
    if csv.writer is not writer:
        csv.writer = writer
