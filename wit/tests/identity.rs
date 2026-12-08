use pishoo_sdk::identity::{Caller, Context, DelegatedCaller, Origin, Principal, ServiceCaller};

#[test]
fn owner_and_delegate_checks_never_grant_a_local_service_owner_privileges() {
    let local = Principal {
        name: "alice.dhttp.net".into(),
        subject: "a".repeat(64),
    };
    let peer = Principal {
        name: "bob.dhttp.net".into(),
        subject: "b".repeat(64),
    };
    let delegate = DelegatedCaller {
        agent: peer.clone(),
        appointment_id: "lease-42".into(),
    };
    for (caller, owner, privileged, actor) in [
        (Caller::Anonymous, false, false, None),
        (Caller::Direct(local.clone()), true, true, Some(&local)),
        (Caller::Direct(peer.clone()), false, false, Some(&peer)),
        (
            Caller::Delegated(delegate.clone()),
            false,
            true,
            Some(&local),
        ),
    ] {
        let context = Context {
            local: local.clone(),
            caller,
        };
        assert_eq!(context.is_owner(), owner);
        assert_eq!(context.is_owner_or_delegated(), privileged);
        assert_eq!(context.effective_actor(), actor);
        let direct = match &context.caller {
            Caller::Direct(caller) => Some(caller),
            _ => None,
        };
        assert_eq!(context.direct_caller(), direct);
        assert_eq!(context.service_package(), None);
    }
    for origin in [
        Origin::Anonymous,
        Origin::Direct(local.clone()),
        Origin::Delegated(delegate.clone()),
    ] {
        let context = Context {
            local: local.clone(),
            caller: Caller::LocalService(ServiceCaller {
                package: "std/comm/group".into(),
                origin: origin.clone(),
            }),
        };
        assert!(!context.is_owner());
        assert!(!context.is_owner_or_delegated());
        assert_eq!(context.effective_actor(), None);
        assert_eq!(context.direct_caller(), None);
        assert!(context.is_service("std/comm/group"));
        let Caller::LocalService(service) = context.caller else {
            unreachable!()
        };
        assert_eq!(service.origin, origin);
    }
}
