import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('ap0', ROOT/'tools/prepare_mt7668_ap0_candidate.py')
ap0 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ap0)


class CandidateSafetyTests(unittest.TestCase):
    def test_unknown_binary_rejected(self):
        for data in (b'', b'x'*ap0.INPUT_SIZE):
            with self.assertRaisesRegex(ValueError, 'Wrong input'):
                ap0.patch(data)

    def test_original_call_encoding(self):
        self.assertEqual(ap0.thumb_bl(ap0.AP_CALL, ap0.ALLOCATOR).hex(), '04f0fff9')
        self.assertEqual(ap0.thumb_bl(ap0.STA_CALL, ap0.ALLOCATOR).hex(), '02f08cfd')
        with self.assertRaises(ValueError):
            ap0.thumb_bl(1, 2)
        with self.assertRaises(ValueError):
            ap0.thumb_bl(0, 1 << 25)

    def test_real_fixture_patch_is_deterministic_and_sta_unchanged(self):
        path = ROOT/'.cache/desktop/android.hardware.wifi@1.0-service'
        if not path.is_file():
            self.skipTest('Optional private exact-vendor fixture not available')
        original = path.read_bytes()
        result, report = ap0.patch(original)
        self.assertEqual(len(result), len(original))
        self.assertEqual(hashlib.sha256(result).hexdigest(),
                         '51250982b1d37db565257ffd90b29beea218485ca1ee8217e16097e4b058354a')
        self.assertEqual(report['changed_bytes'], 30)
        # Whole STA function, original allocator and property strings preserved.
        for start, size in ((0x11334, 520), (0x13E74, 408), (0x3645F, 21)):
            self.assertEqual(result[start:start+size], original[start:start+size])
        self.assertEqual(ap0.patch(original)[0], result)
        with self.assertRaises(ValueError):
            ap0.patch(result)

    def test_helper_arm_emulation_preserves_abi_and_buffer_bounds(self):
        try:
            from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
            from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1,
                UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
                UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
                UC_ARM_REG_SP, UC_ARM_REG_LR)
        except ImportError:
            self.skipTest('Optional ARM emulator not installed')
        registers = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
                     UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11]
        # Two mappings test that helper and BL are position independent under ASLR.
        for base in (0x100000, 0x70000000):
            u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
            u.mem_map(base, 0x40000)
            u.mem_map(0x200000, 0x1000)
            u.mem_write(base+ap0.AP_CALL, ap0.thumb_bl(ap0.AP_CALL, ap0.HELPER))
            u.mem_write(base+ap0.HELPER, ap0.HELPER_CODE)
            u.mem_write(0x200000, b'\xCC'*64)
            u.reg_write(UC_ARM_REG_R0, 0x200010)
            u.reg_write(UC_ARM_REG_R1, 0x200030)  # old 'this' pointer, not dereferenced
            u.reg_write(UC_ARM_REG_SP, 0x200800)
            for index, reg in enumerate(registers):
                u.reg_write(reg, 0x7770+index)
            u.emu_start((base+ap0.AP_CALL)|1, base+ap0.AP_CALL+4, count=30)
            self.assertEqual(bytes(u.mem_read(0x200010, 12)), b'\x06ap0'+b'\0'*8)
            self.assertEqual(bytes(u.mem_read(0x200000, 16)), b'\xCC'*16)
            self.assertEqual(bytes(u.mem_read(0x20001C, 36)), b'\xCC'*36)
            self.assertEqual(u.reg_read(UC_ARM_REG_R0), 0x200010)
            self.assertEqual(u.reg_read(UC_ARM_REG_SP), 0x200800)
            self.assertEqual(u.reg_read(UC_ARM_REG_LR), (base+ap0.AP_CALL+4)|1)
            for index, reg in enumerate(registers):
                self.assertEqual(u.reg_read(reg), 0x7770+index)
