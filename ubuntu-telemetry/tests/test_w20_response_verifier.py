from response.executor import LinuxResponseExecutor
from response.verifier import UbuntuResponseVerifier


def test_enable_account_simulation_and_protected_account_guard():
    exec_sim = LinuxResponseExecutor(simulation_mode=True)
    res = exec_sim.execute("ENABLE_ACCOUNT", {"username": "testuser"})
    assert res["action"] == "ENABLE_ACCOUNT"
    assert res["simulated"] is True
    assert res["target_user"] == "testuser"

    try:
        exec_sim.execute("ENABLE_ACCOUNT", {"username": "root"})
        raise AssertionError("root must be protected")
    except PermissionError:
        pass


def test_ubuntu_response_verifier_simulation_and_fail_closed():
    v_no_insp = UbuntuResponseVerifier()
    sim_out = v_no_insp.verify("BLOCK_SOURCE", {"ip": "203.0.113.1"}, {"simulated": True})
    assert sim_out["verification_status"] == "PASSED"
    assert sim_out["synthetic_observation"] is True

    # Real (non-simulated) without inspector fails closed
    real_fail = v_no_insp.verify("BLOCK_SOURCE", {"ip": "203.0.113.1"}, {"simulated": False})
    assert real_fail["verification_status"] == "VERIFICATION_FAILED"
    assert real_fail["synthetic_observation"] is False

    # Real with matching inspector passes
    v_ok = UbuntuResponseVerifier(firewall_inspector=lambda ip: {"rule_present": ip == "203.0.113.1"})
    real_ok = v_ok.verify("BLOCK_SOURCE", {"ip": "203.0.113.1"}, {"simulated": False})
    assert real_ok["verification_status"] == "PASSED"
    assert real_ok["synthetic_observation"] is False

    # Account verification for ENABLE_ACCOUNT
    v_acct = UbuntuResponseVerifier(account_inspector=lambda u: {"locked": False})
    acct_ok = v_acct.verify("ENABLE_ACCOUNT", {"username": "testuser"}, {"simulated": False})
    assert acct_ok["verification_status"] == "PASSED"


def test_w27_verifier_factory_and_isolation_watchdog():
    from response.verifier import UbuntuIsolationWatchdog

    v = UbuntuResponseVerifier.from_default_inspectors()
    assert v.firewall_inspector is not None
    assert v.process_inspector is not None
    assert v.account_inspector is not None

    wd = UbuntuIsolationWatchdog(max_isolation_seconds=60)
    assert wd.should_trigger_recovery(100.0) is False
    wd.mark_isolated("cmd-1", 100.0)
    assert wd.get_status()["isolated"] is True
    assert wd.should_trigger_recovery(130.0) is False
    assert wd.should_trigger_recovery(165.0) is True
    wd.mark_restored()
    assert wd.get_status()["isolated"] is False
