"""A SAML IdP that repeats the same Attribute once per value (Keycloak 'Single Group Attribute' off) must not lose groups."""
import os, sys, tempfile, pathlib
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from lxml import etree


def test_repeated_attribute_values_merge():
    from app.p4 import sso
    xml = ('<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:AttributeStatement>'
           '<saml:Attribute Name="groups"><saml:AttributeValue>A</saml:AttributeValue></saml:Attribute>'
           '<saml:Attribute Name="groups"><saml:AttributeValue>B</saml:AttributeValue><saml:AttributeValue>C</saml:AttributeValue></saml:Attribute>'
           '<saml:Attribute Name="email"><saml:AttributeValue>u@x.example</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>')
    got = sso.saml_attrs(etree.fromstring(xml))
    assert got == {"groups": ["A", "B", "C"], "email": ["u@x.example"]}
