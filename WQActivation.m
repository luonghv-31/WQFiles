//
//  WQActivation.m
//  WQ Files
//
//  GPL-3.0-or-later.
//

#import "WQActivation.h"
#import "WQAccess.h"
#import <CommonCrypto/CommonDigest.h>
#import <Security/Security.h>
#import <mach/mach.h>
#import <dlfcn.h>

// ---- Settings to fill in -------------------------------------------------

// Base URL of the activation server (no trailing slash).
static NSString *const kWQActivationServer = @"https://your-server.example.com/api";

// The server's public key (ECDSA P-256, X9.63 uncompressed point, base64).
// The server signs every answer with the private half. While this is empty
// the signature is NOT checked (development only: anyone could fake a server).
static NSString *const kWQActivationPublicKey = @"";

// Mixed into the hash of the serial number, so the id is not the bare serial.
static NSString *const kWQActivationSalt = @"change-me-before-release";

// How long the app keeps working when the server can't be reached, counted
// from the last successful check.
static const NSTimeInterval kWQActivationOfflineGrace = 3 * 24 * 3600;

// ---- Storage ----------------------------------------------------------------

static NSString *const kWQActService = @"WQFiles.Activation";
static NSString *const kWQActPrefPrefix = @"WQAct_";
static NSString *const kWQActLastOKPref = @"WQActLastOK";

// Keychain first; the app's own preferences when the signer left out the
// keychain entitlement (same fallback as the Wi-Fi Sharing password).
static NSDictionary *WQActQuery(NSString *account)
{
    return @{(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
             (__bridge id)kSecAttrService: kWQActService,
             (__bridge id)kSecAttrAccount: account};
}

static NSString *WQActStoreGet(NSString *account)
{
    NSMutableDictionary *query = [WQActQuery(account) mutableCopy];
    query[(__bridge id)kSecReturnData] = @YES;
    query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
    CFTypeRef result = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &result) == errSecSuccess && result) {
        NSData *data = (__bridge_transfer NSData *)result;
        NSString *value = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (value.length) return value;
    }
    return [NSUserDefaults.standardUserDefaults stringForKey:[kWQActPrefPrefix stringByAppendingString:account]];
}

static void WQActStoreSet(NSString *account, NSString *value)
{
    NSString *prefKey = [kWQActPrefPrefix stringByAppendingString:account];
    SecItemDelete((__bridge CFDictionaryRef)WQActQuery(account));
    NSMutableDictionary *item = [WQActQuery(account) mutableCopy];
    item[(__bridge id)kSecValueData] = [value dataUsingEncoding:NSUTF8StringEncoding];
    item[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
    OSStatus status = SecItemAdd((__bridge CFDictionaryRef)item, NULL);
    if (status == errSecSuccess) {
        [NSUserDefaults.standardUserDefaults removeObjectForKey:prefKey];
        return;
    }
    wq_log(@"activation: keychain refused %@ (%d); kept in the app's preferences instead", account, (int)status);
    [NSUserDefaults.standardUserDefaults setObject:value forKey:prefKey];
}

// ---- Serial number (test) ---------------------------------------------------

typedef mach_port_t wq_io_object_t;

// IOKit has no header in the iOS SDK, so it is loaded by hand.
static NSString *WQActSerialFromIOKit(NSString **why)
{
    void *handle = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
    if (!handle) { if (why) *why = @"IOKit: dlopen failed"; return nil; }
    CFMutableDictionaryRef (*matching)(const char *) =
        (CFMutableDictionaryRef (*)(const char *))dlsym(handle, "IOServiceMatching");
    wq_io_object_t (*getService)(mach_port_t, CFDictionaryRef) =
        (wq_io_object_t (*)(mach_port_t, CFDictionaryRef))dlsym(handle, "IOServiceGetMatchingService");
    CFTypeRef (*createProperty)(wq_io_object_t, CFStringRef, CFAllocatorRef, uint32_t) =
        (CFTypeRef (*)(wq_io_object_t, CFStringRef, CFAllocatorRef, uint32_t))dlsym(handle, "IORegistryEntryCreateCFProperty");
    kern_return_t (*release)(wq_io_object_t) = (kern_return_t (*)(wq_io_object_t))dlsym(handle, "IOObjectRelease");
    if (!matching || !getService || !createProperty || !release) {
        if (why) *why = @"IOKit: symbols missing";
        return nil;
    }
    wq_io_object_t service = getService(MACH_PORT_NULL, matching("IOPlatformExpertDevice"));
    if (service == MACH_PORT_NULL) { if (why) *why = @"IOKit: IOPlatformExpertDevice not reachable"; return nil; }
    NSString *serial = nil;
    for (NSString *key in @[@"IOPlatformSerialNumber", @"serial-number"]) {
        CFTypeRef value = createProperty(service, (__bridge CFStringRef)key, kCFAllocatorDefault, 0);
        if (!value) continue;
        if (CFGetTypeID(value) == CFStringGetTypeID()) {
            serial = [(__bridge NSString *)value copy];
        } else if (CFGetTypeID(value) == CFDataGetTypeID()) {
            NSData *data = (__bridge NSData *)value;
            size_t length = strnlen((const char *)data.bytes, data.length);   // the data is padded with zeros
            serial = [[NSString alloc] initWithBytes:data.bytes length:length encoding:NSUTF8StringEncoding];
        }
        CFRelease(value);
        if (serial.length) break;
    }
    release(service);
    if (!serial.length) { if (why) *why = @"IOKit: serial property not readable"; return nil; }
    return serial;
}

static NSString *WQActSerialFromMobileGestalt(NSString **why)
{
    void *handle = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_NOW);
    if (!handle) { if (why) *why = @"MobileGestalt: dlopen failed"; return nil; }
    CFTypeRef (*copyAnswer)(CFStringRef) = (CFTypeRef (*)(CFStringRef))dlsym(handle, "MGCopyAnswer");
    if (!copyAnswer) { if (why) *why = @"MobileGestalt: MGCopyAnswer missing"; return nil; }
    CFTypeRef value = copyAnswer(CFSTR("SerialNumber"));
    NSString *serial = nil;
    if (value && CFGetTypeID(value) == CFStringGetTypeID()) serial = [(__bridge NSString *)value copy];
    if (value) CFRelease(value);
    if (!serial.length) { if (why) *why = @"MobileGestalt: SerialNumber refused"; return nil; }
    return serial;
}

NSString *wq_activation_hardware_serial(NSString **why)
{
    NSString *ioWhy = nil, *mgWhy = nil;
    NSString *serial = WQActSerialFromIOKit(&ioWhy);
    if (!serial.length) serial = WQActSerialFromMobileGestalt(&mgWhy);
    if (!serial.length && why) *why = [NSString stringWithFormat:@"%@; %@", ioWhy ?: @"IOKit: ?", mgWhy ?: @"MobileGestalt: ?"];
    return serial.length ? serial : nil;
}

// ---- Device id --------------------------------------------------------------

static NSString *WQActSHA256Hex(NSString *text)
{
    NSData *data = [text dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [hex appendFormat:@"%02x", digest[i]];
    return hex;
}

NSString *wq_activation_device_id(NSString **source)
{
    static NSString *deviceID, *deviceSource;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *why = nil;
        NSString *serial = wq_activation_hardware_serial(&why);
        if (serial.length) {
            deviceID = WQActSHA256Hex([NSString stringWithFormat:@"%@|%@", kWQActivationSalt, serial]);
            deviceSource = @"hardware";
            wq_log(@"activation: device id from the serial number");   // never the serial itself
            return;
        }
        wq_log(@"activation: serial number not readable (%@); using a random id for this install", why ?: @"?");
        NSString *stored = WQActStoreGet(@"device");
        if (!stored.length) {
            stored = NSUUID.UUID.UUIDString;
            WQActStoreSet(@"device", stored);
        }
        deviceID = stored;
        deviceSource = @"install";
    });
    if (source) *source = deviceSource;
    return deviceID;
}

// ---- Server -----------------------------------------------------------------

static BOOL WQActVerifySignature(NSString *payload, NSString *signatureBase64)
{
    if (!kWQActivationPublicKey.length) {
        wq_log(@"activation: WARNING the server's signature is not checked (no public key set)");
        return YES;
    }
    NSData *keyData = [[NSData alloc] initWithBase64EncodedString:kWQActivationPublicKey options:0];
    NSData *signature = [[NSData alloc] initWithBase64EncodedString:signatureBase64 ?: @"" options:0];
    if (!keyData.length || !signature.length) return NO;
    NSDictionary *attributes = @{(__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
                                 (__bridge id)kSecAttrKeyClass: (__bridge id)kSecAttrKeyClassPublic,
                                 (__bridge id)kSecAttrKeySizeInBits: @256};
    SecKeyRef key = SecKeyCreateWithData((__bridge CFDataRef)keyData, (__bridge CFDictionaryRef)attributes, NULL);
    if (!key) return NO;
    BOOL ok = SecKeyVerifySignature(key, kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
                                    (__bridge CFDataRef)[payload dataUsingEncoding:NSUTF8StringEncoding],
                                    (__bridge CFDataRef)signature, NULL);
    CFRelease(key);
    return ok;
}

// POSTs `fields` (plus the device id, a nonce and the version) to `path`.
// The answer is {"payload": "<json text>", "sig": "<base64>"}; the payload
// must repeat the nonce and carry a fresh timestamp. `done` runs on the main
// thread with the payload, or with an error text when the server could not be
// reached or its answer is not trustworthy.
static void WQActPost(NSString *path, NSDictionary *fields, void (^done)(NSDictionary *_Nullable payload, NSString *_Nullable error))
{
    NSString *source = nil;
    NSString *deviceID = wq_activation_device_id(&source);
    NSString *nonce = NSUUID.UUID.UUIDString;
    NSMutableDictionary *body = [fields mutableCopy];
    body[@"device_id"] = deviceID;
    body[@"id_source"] = source ?: @"";
    body[@"nonce"] = nonce;
    body[@"version"] = NSBundle.mainBundle.infoDictionary[@"CFBundleShortVersionString"] ?: @"0";
    NSData *json = [NSJSONSerialization dataWithJSONObject:body options:0 error:NULL];

    NSURLSessionConfiguration *config = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    config.timeoutIntervalForRequest = 15;
    config.HTTPCookieStorage = nil;
    config.URLCache = nil;
    config.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    NSURL *url = [NSURL URLWithString:[kWQActivationServer stringByAppendingString:path]];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    request.HTTPMethod = @"POST";
    request.HTTPBody = json;
    [request setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];

    NSURLSession *session = [NSURLSession sessionWithConfiguration:config];
    [[session dataTaskWithRequest:request completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        NSInteger status = [response isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)response).statusCode : 0;
        NSDictionary *payload = nil;
        NSString *failure = nil;
        if (error || status != 200 || data.length > 64 * 1024) {
            failure = error.localizedDescription ?: [NSString stringWithFormat:@"HTTP %ld", (long)status];
        } else {
            NSDictionary *envelope = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
            NSString *text = [envelope isKindOfClass:NSDictionary.class] ? envelope[@"payload"] : nil;
            NSString *sig = [envelope isKindOfClass:NSDictionary.class] ? envelope[@"sig"] : nil;
            NSData *textData = [text isKindOfClass:NSString.class] ? [text dataUsingEncoding:NSUTF8StringEncoding] : nil;
            NSDictionary *parsed = textData ? [NSJSONSerialization JSONObjectWithData:textData options:0 error:NULL] : nil;
            if (![parsed isKindOfClass:NSDictionary.class]) {
                failure = @"unreadable answer";
            } else if (!WQActVerifySignature(text, [sig isKindOfClass:NSString.class] ? sig : nil)) {
                failure = @"bad signature";
            } else if (![parsed[@"nonce"] isEqual:nonce]) {
                failure = @"answer is for another request";
            } else if ([parsed[@"ts"] isKindOfClass:NSNumber.class] &&
                       fabs([parsed[@"ts"] doubleValue] - NSDate.date.timeIntervalSince1970) > 300) {
                failure = @"answer is too old (check the clock)";
            } else {
                payload = parsed;
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (failure) wq_log(@"activation: %@ failed (%@)", path, failure);
            done(payload, failure);
        });
    }] resume];
    [session finishTasksAndInvalidate];
}

// ---- Popup and check --------------------------------------------------------

static BOOL gWQActChecking;     // a request is under way
static BOOL gWQActPopupShown;   // a popup is up (or about to be)

static void WQActCheck(void);

static UIViewController *WQActTopViewController(void)
{
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class] || scene.activationState != UISceneActivationStateForegroundActive) continue;
        for (UIWindow *window in ((UIWindowScene *)scene).windows) {
            if (!window.isKeyWindow) continue;
            UIViewController *top = window.rootViewController;
            while (top.presentedViewController && !top.presentedViewController.isBeingDismissed) top = top.presentedViewController;
            return top;
        }
    }
    return nil;
}

static void WQActMarkActivated(void)
{
    [NSUserDefaults.standardUserDefaults setObject:NSDate.date forKey:kWQActLastOKPref];
}

static void WQActShowPopup(NSString *message, BOOL retryOnly)
{
    if (gWQActPopupShown) return;
    gWQActPopupShown = YES;
    UIViewController *top = WQActTopViewController();
    // Not ready, or another alert is up: try again a moment later.
    if (!top || [top isKindOfClass:UIAlertController.class]) {
        gWQActPopupShown = NO;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            WQActShowPopup(message, retryOnly);
        });
        return;
    }
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:retryOnly ? @"Can't reach the server" : @"Activation required"
                                                                   message:message
                                                            preferredStyle:UIAlertControllerStyleAlert];
    if (retryOnly) {
        [alert addAction:[UIAlertAction actionWithTitle:@"Try Again" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
            (void)a;
            gWQActPopupShown = NO;
            WQActCheck();
        }]];
    } else {
        [alert addTextFieldWithConfigurationHandler:^(UITextField *field) {
            field.placeholder = @"Activation key";
            field.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
            field.autocorrectionType = UITextAutocorrectionTypeNo;
            field.text = WQActStoreGet(@"key");
        }];
        __weak UIAlertController *weakAlert = alert;
        [alert addAction:[UIAlertAction actionWithTitle:@"Activate" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
            (void)a;
            NSString *key = [weakAlert.textFields.firstObject.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            gWQActPopupShown = NO;
            if (!key.length) { WQActShowPopup(@"Enter your activation key.", NO); return; }
            gWQActChecking = YES;   // no second check while this request is under way
            WQActPost(@"/activate", @{@"key": key}, ^(NSDictionary *payload, NSString *error) {
                gWQActChecking = NO;
                if (error) { WQActShowPopup([NSString stringWithFormat:@"The server could not be reached (%@).", error], NO); return; }
                if ([payload[@"activated"] boolValue]) {
                    WQActStoreSet(@"key", key);
                    WQActMarkActivated();
                    wq_log(@"activation: activated");
                    return;
                }
                NSString *reply = [payload[@"message"] isKindOfClass:NSString.class] ? payload[@"message"] : nil;
                WQActShowPopup(reply ?: @"This key is not valid for this device.", NO);
            });
        }]];
    }
    [top presentViewController:alert animated:YES completion:nil];
}

// Asks the server; shows the popup when the answer is "not activated" and
// again after every refusal, until the server accepts.
static void WQActCheck(void)
{
    if (gWQActChecking || gWQActPopupShown) return;
    gWQActChecking = YES;
    NSString *key = WQActStoreGet(@"key");
    WQActPost(@"/check", @{@"key": key ?: @""}, ^(NSDictionary *payload, NSString *error) {
        gWQActChecking = NO;
        if (error) {
            NSDate *last = [NSUserDefaults.standardUserDefaults objectForKey:kWQActLastOKPref];
            if ([last isKindOfClass:NSDate.class] && -last.timeIntervalSinceNow < kWQActivationOfflineGrace) {
                wq_log(@"activation: server unreachable, still inside the offline grace period");
                return;
            }
            WQActShowPopup(@"Activation needs an internet connection the first time and after a few days offline.", YES);
            return;
        }
        if ([payload[@"activated"] boolValue]) {
            WQActMarkActivated();
            return;
        }
        NSString *reply = [payload[@"message"] isKindOfClass:NSString.class] ? payload[@"message"] : nil;
        WQActShowPopup(reply ?: @"Enter your activation key to use WQ Files.", NO);
    });
}

void wq_activation_start(void)
{
    dispatch_async(dispatch_get_main_queue(), ^{
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            [NSNotificationCenter.defaultCenter addObserverForName:UIApplicationDidBecomeActiveNotification
                                                            object:nil queue:NSOperationQueue.mainQueue
                                                        usingBlock:^(NSNotification *n) { (void)n; WQActCheck(); }];
        });
        WQActCheck();
    });
}
