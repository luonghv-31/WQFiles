//
//  WQActivation.h
//  WQ Files
//
//  Activation check at launch: asks the activation server whether this
//  device is activated; if not, shows a key popup and shows it again until
//  the server says yes. One key works for one device.
//
//  GPL-3.0-or-later.
//

#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

// Starts the check (call once, after the first window is visible). It runs
// again every time the app becomes active.
void wq_activation_start(void);

// The device id sent to the server, and where it came from: "hardware" (a
// hash of the serial number, survives a reset) or "install" (a random id kept
// in the keychain, lost when the data is erased).
NSString *wq_activation_device_id(NSString *_Nullable *_Nullable source);

NSString *wq_activation_hardware_serial(NSString **why);

// Tries to read the serial number (IOKit first, MobileGestalt second). Nil
// when the sandbox refuses; `why` then says what failed, for the Log.
NSString *_Nullable wq_activation_hardware_serial(NSString *_Nullable *_Nullable why);

NS_ASSUME_NONNULL_END
