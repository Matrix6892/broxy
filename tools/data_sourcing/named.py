"""Additional preregistered contrast after seeing cal's no-kind cost, before reading audit."""
from copy import deepcopy
from corpus import read, save, require, DATA
from experiment import arm, paths, score, policy
from gate import CASCADE, OUT, daemon, regression


def named_policy():
    p=deepcopy(read(CASCADE))
    for r in p['calibration']['cuts']:
        r[1:]=[.5]*5
    return p


def run():
    arm_id = 'named_only'
    p=named_policy()
    with daemon(p) as server:
        arm(server,arm_id,'ood_cal')
        cal,base = score(arm_id),score('cascade')
        suitable = cal['errors'] < base['errors'] and all(set(cal[k])<=set(base[k])
                    for k in ['standalone_misses','proxy_misses'])
        decision={'cuts':p['calibration']['cuts'],'cal':cal,'passed_cal':suitable}
        save(OUT/'named-cal.json',decision)
        print('named_only',cal['errors'],suitable,flush=True)
        if suitable:
            arm(server,arm_id,'ood_audit')
            save(OUT/'named_only-regression.json',regression(server))


if __name__=='__main__':
    run()

