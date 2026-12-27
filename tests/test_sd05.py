import sqlite3
import unittest
from app.core import dashboard_store,sd_next,check_producers,sd05

class Package05(unittest.TestCase):
    def setUp(self):
        self.db=d=sqlite3.connect(":memory:")
        self.addCleanup(d.close)
        d.executescript("""
        CREATE TABLE incident_logs(timestamp,node_id,hostname,service,incident_type,message,status,suppressed);
        CREATE TABLE node_metrics(timestamp,cpu,ram,disk);
        CREATE TABLE telephony_node_profiles(node_id,profile_key,enabled);
        CREATE TABLE network_devices(id,poll_interval_sec,enabled);
        CREATE TABLE resource_rules(node_id,metric,sd_rule_id,is_active);
        CREATE TABLE service_rules(node_id,service_name,desired_state);
        INSERT INTO network_devices VALUES('sw',60,1);
        """)
        dashboard_store.migrate(d)
        sd_next.migrate(d)
        check_producers.migrate(d)
        sd05.migrate(d)
        sd05.migrate(d)

    def poll(self,levels,rev=None,now=1000,muted=False):
        return sd05.publish(self.db,"network","sw","snmp","Switch",rev or sd05.reserve(self.db),
                            1000,levels,muted,"TELEGRAM",now)
    def status(self,now=1000,blockers=()):
        with self.db:
            self.db.execute("BEGIN")
            return sd05.coverage(self.db,[],now,[],blockers)
    def count(self,table):
        return self.db.execute("SELECT count(*) FROM "+table).fetchone()[0]

    def test_missing_expiry_and_gate(self):
        self.assertFalse(self.status()["ready"])
        self.poll({"device":"ok"})
        self.assertTrue(self.status()["ready"])
        self.assertFalse(self.status(1180)["ready"])
        self.assertFalse(self.status(blockers=["Startup degraded"])["ready"])
    def test_unselected_port(self):
        self.poll({"device":"ok","iface:1":"critical"})
        self.assertEqual(self.count("sd_cases"),0)
    def test_omission(self):
        with self.db:
            sd05.watch(self.db,"network","sw","snmp","iface:1")
        self.poll({"device":"ok","iface:1":"critical"})
        self.poll({"device":"ok"})
        self.assertFalse(self.status()["ready"])
        self.assertEqual(self.count("sd_check_events"),1)
        self.assertEqual(self.poll({"device":"ok","iface:1":"ok"})["iface:1"],"RESOLVED")
    def test_late(self):
        a,b=sd05.reserve(self.db),sd05.reserve(self.db)
        self.poll({"device":"warning"},b)
        self.assertEqual(self.poll({"device":"ok","iface:9":"critical"},a)["device"],"replay")
        self.assertEqual(self.count("sd05_targets"),0)
        self.assertEqual(self.poll({"device":"ok"},now=1300)["device"],"gap")
        self.assertEqual(self.count("sd_check_events"),1)
    def test_muted(self):
        self.poll({"device":"warning"},muted=True)
        self.assertEqual(self.count("sd_check_events"),0)
    def test_source_isolation(self):
        with self.db:
            self.db.execute("INSERT INTO telephony_node_profiles VALUES('p','freepbx_asterisk',1)")
        for src,state in [("agent","critical"),("external","ok")]:
            sd05.publish(self.db,"telephony","p",src,"PBX",sd05.reserve(self.db),
                         1000,{"ami":"ok","trunk:a":state},False,"TELEGRAM",1000)
        self.assertEqual(len(dashboard_store.cases(self.db)),1)
    def test_normalize(self):
        self.assertEqual(sd05.network({"error":"timeout"}),{"device":"warning"})
        self.assertEqual(sd05.network({"status":"degraded","interfaces":[{"index":1,"level":"critical"}]}),
                         {"device":"ok","iface:1":"critical"})
        self.assertEqual(sd05.pbx({},{"ami":True},[]),{"ami":"unknown"})
        self.assertEqual(sd05.pbx({"esl_reachable":False},{},[]),{"esl":"warning"})
        result=sd05.pbx({"ami_reachable":True,"ami_logged_in":True},{"ami":True},
                        [{"check":"rtp:one","level":"critical"},{"check":"rtp:two","level":"ok"}])
        self.assertEqual(result,{"ami":"ok","rtp":"critical"})
    def test_rollback(self):
        self.db.execute("""CREATE TRIGGER stop BEFORE INSERT ON sd_check_events
                         BEGIN SELECT RAISE(ABORT,'test'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.poll({"device":"warning"})
        self.assertEqual(self.count("sd_cases"),0)
        self.assertEqual(self.count("sd_check_cursor"),0)
    def test_real_poll_without_network_io(self):
        from unittest.mock import patch
        from app.core import network
        d=self.db
        d.execute("DROP TABLE network_devices")
        network.ensure_network_tables(d)
        with patch.object(network,"_encrypt",return_value=""):
            network.create_device(d,"sw","Switch","192.0.2.1",community="test")
        with patch.object(network,"_device_credentials",return_value=("",{})), \
             patch.object(network,"snmp_get",return_value={"error":"timeout"}), \
             patch("app.core.db.maintenance_active",return_value=False):
            network.poll_device(d,{"id":"sw","host":"192.0.2.1"})
        self.assertEqual(self.count("sd_check_events"),1)
    def test_web_profile_is_not_esl(self):
        with self.db:
            self.db.execute("INSERT INTO telephony_node_profiles VALUES('web','crm_web',1)")
        self.assertIsNone(sd05.config(self.db,"telephony","web","external"))
        self.poll({"device":"ok"})
        self.assertFalse(self.status()["ready"])
