import Crypto
import Foundation
import SecretBytes
import TestSupport

@testable import RAAE

/// Read the raw bytes of a `SymmetricKey` (test-only; production keeps keys opaque).
func keyBytes(_ key: SymmetricKey) -> [UInt8] { key.withUnsafeBytes { Array($0) } }

/// Hex of a `SymmetricKey`'s bytes.
func keyHex(_ key: SymmetricKey) -> String { Hex.encode(keyBytes(key)) }

/// Read the raw bytes of a zeroizing `SecretBytes` (test-only).
func keyBytes(_ secret: SecretBytes) -> [UInt8] { secret.withUnsafeBytes { Array($0) } }

/// Hex of a `SecretBytes`'s bytes.
func keyHex(_ secret: SecretBytes) -> String { Hex.encode(keyBytes(secret)) }
