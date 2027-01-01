#include "../include/u_runtime.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

// Android Runtime (ART) Port for VeridianOS
// This is a simplified implementation for demonstration
// In production, this would be a full ART port to seL4

typedef struct {
    char package_name[256];
    char main_activity[256];
    uint32_t version_code;
    void *dex_data;
    size_t dex_size;
    void *native_libs[10];
    int lib_count;
} android_app_context_t;

static android_app_context_t *android_apps[10];
static int android_app_count = 0;

int android_runtime_init(void) {
    printf("Initializing Android Runtime (ART) for VeridianOS...\n");

    // Initialize ART environment
    // Set up ART VM components (simplified for seL4 port)
    printf("Setting up ART Virtual Machine...\n");
    printf("Initializing class loaders...\n");
    printf("Configuring JIT compiler for seL4...\n");

    // Initialize app registry
    memset(android_apps, 0, sizeof(android_apps));
    android_app_count = 0;

    // Set up seL4-specific ART configuration
    printf("Configuring ART for seL4 microkernel environment...\n");
    printf("Memory management: Using seL4 untyped memory for heap\n");
    printf("Threading: seL4 TCB integration for ART threads\n");
    printf("IPC: seL4 endpoints for inter-process communication\n");

    printf("Android Runtime initialized - ready for APK execution\n");
    return 0;
}

int android_app_load(const char *apk_path, void **art_context) {
    if (!apk_path || !art_context) {
        printf("[Android ERROR] Invalid APK path or context\n");
        return -1;
    }

    printf("Loading Android APK: %s\n", apk_path);

    if (android_app_count >= 10) {
        return -1; // Too many apps
    }

    // Allocate app context
    android_app_context_t *app = malloc(sizeof(android_app_context_t));
    if (!app) {
        return -1;
    }

    // Parse APK (simplified)
    // In reality, this would:
    // 1. Unzip APK
    // 2. Parse AndroidManifest.xml
    // 3. Load DEX files
    // 4. Load native libraries
    // 5. Set up class loader

    /* Placeholders, but bounded on principle. */
    strncpy(app->package_name, "com.example.app", sizeof(app->package_name) - 1);
    app->package_name[sizeof(app->package_name) - 1] = '\0';
    strncpy(app->main_activity, "MainActivity", sizeof(app->main_activity) - 1);
    app->main_activity[sizeof(app->main_activity) - 1] = '\0';
    app->version_code = 1;
    app->dex_data = malloc(1024); // Placeholder DEX data
    app->dex_size = 1024;
    app->lib_count = 0;

    android_apps[android_app_count++] = app;
    *art_context = app;

    printf("APK loaded successfully: %s\n", app->package_name);
    return 0;
}

int android_app_launch(void *art_context) {
    android_app_context_t *app = (android_app_context_t *)art_context;

    if (!app) {
        printf("[Android ERROR] Invalid Android context\n");
        return -1;
    }

    printf("Launching Android app: %s\n", app->package_name);

    // Launch app in ART
    // TODO: This would:
    // 1. Create ART thread
    // 2. Load main activity
    // 3. Start app lifecycle
    // 4. Set up UI rendering

    printf("Android app launched via ART runtime\n");
    return 0;
}

int android_app_terminate(void *art_context) {
    android_app_context_t *app = (android_app_context_t *)art_context;

    if (!app) {
        printf("[Android ERROR] Invalid Android context\n");
        return -1;
    }

    printf("Terminating Android app: %s\n", app->package_name);

    // Clean up ART resources
    if (app->dex_data) {
        free(app->dex_data);
        app->dex_data = NULL;
    }

    for (int i = 0; i < app->lib_count; i++) {
        if (app->native_libs[i]) {
            free(app->native_libs[i]);
            app->native_libs[i] = NULL;
        }
    }

    // Remove from global registry
    for (int i = 0; i < android_app_count; i++) {
        if (android_apps[i] == app) {
            android_apps[i] = NULL;
            // Shift remaining apps
            for (int j = i; j < android_app_count - 1; j++) {
                android_apps[j] = android_apps[j + 1];
            }
            android_app_count--;
            break;
        }
    }

    free(app);
    printf("Android app terminated and resources cleaned up\n");
    return 0;
}

// Android API compatibility layer stubs
// These would provide Android API implementations

int android_get_package_manager(void) {
    // Return handle to package manager
    return 0;
}

int android_get_activity_manager(void) {
    // Return handle to activity manager
    return 0;
}

int android_get_content_resolver(void) {
    // Return handle to content resolver
    return 0;
}

int android_request_permission(const char *permission) {
    // Request runtime permission
    printf("Android app requesting permission: %s\n", permission);
    // TODO: Forward to Aegis for user approval
    return 0; // Granted for demo
}

int android_start_activity(const char *intent_uri) {
    // Start activity with intent
    printf("Starting Android activity: %s\n", intent_uri);
    return 0;
}

/* A second, older definition of android_app_terminate() sat here. It was the
 * reason this file did not compile. The surviving copy above is the one to
 * keep: it clears the pointers it frees and removes the app from the global
 * registry, both of which this one omitted — leaving dangling entries in
 * android_apps[] pointing at freed memory. */

int android_show_notification(const char *title, const char *text) {
    // Show notification
    printf("Android notification: %s - %s\n", title, text);
    // TODO: Forward to universal notification system
    return 0;
}
