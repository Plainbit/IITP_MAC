#include <Security/Authorization.h>
#include <stdio.h>
#include <stdlib.h>

/*
 * requestAdminAndRelaunch launches 'binaryPath' with root privileges using
 * the macOS Authorization Services API. This maintains the calling app's
 * bundle context, which allows FDA (Full Disk Access) to be inherited by
 * the elevated process.
 *
 * Returns 0 on success, non-zero on failure.
 */
int requestAdminAndRelaunch(const char* binaryPath) {
    AuthorizationRef authRef = NULL;

    OSStatus status = AuthorizationCreate(
        NULL,
        kAuthorizationEmptyEnvironment,
        kAuthorizationFlagDefaults,
        &authRef
    );
    if (status != errAuthorizationSuccess) {
        return (int)status;
    }

    AuthorizationItem authItem = {"system.privilege.admin", 0, NULL, 0};
    AuthorizationRights authRights = {1, &authItem};
    AuthorizationFlags flags =
        kAuthorizationFlagDefaults |
        kAuthorizationFlagInteractionAllowed |
        kAuthorizationFlagPreAuthorize |
        kAuthorizationFlagExtendRights;

    status = AuthorizationCopyRights(
        authRef,
        &authRights,
        kAuthorizationEmptyEnvironment,
        flags,
        NULL
    );
    if (status != errAuthorizationSuccess) {
        AuthorizationFree(authRef, kAuthorizationFlagDestroyRights);
        return (int)status;
    }

    char* args[] = {NULL};
    FILE* pipe = NULL;

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    status = AuthorizationExecuteWithPrivileges(
        authRef,
        binaryPath,
        kAuthorizationFlagDefaults,
        args,
        &pipe
    );
#pragma clang diagnostic pop

    AuthorizationFree(authRef, kAuthorizationFlagDestroyRights);
    return (int)status;
}
