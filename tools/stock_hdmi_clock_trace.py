#!/usr/bin/env python3
"""Bounded stock ARM helper emulation; all register/delay calls are intercepted.

Never run a kernel/firmware as a guest. Only the selected hash-pinned function
range can execute, plus fixed return stubs. No host devices, syscalls or actual
MMIO are provided. Delays are counted, not timed. Results are offline traces,
not evidence of PLL lock, voltages, clock accuracy or boot on hardware.
"""
import struct
from port_gxlx2_hdmi_clock import verify_stock


class TraceMachine:
    def __init__(self,mem,profile):
        verify_stock(mem,profile)
        self.mem,self.profile=mem,profile

    def run(self,name,args=(),lock_after=0,stop=None):
        from unicorn import Uc,UcError,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_PROT_READ,UC_PROT_EXEC,UC_PROT_WRITE
        from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC
        d=self.profile['stock_functions'][name];start=d['address'];end=start+d['bytes']
        if stop is not None and (not start<=stop<end or stop%4):raise ValueError('Stop must be inside selected stock function')
        uc=Uc(UC_ARCH_ARM,UC_MODE_ARM);pages=set()
        def map_range(at,size,permission):
            lo=at & ~4095;hi=(at+size+4095)&~4095
            for page in range(lo,hi,4096):
                if page not in pages:uc.mem_map(page,4096,permission);pages.add(page)
        map_range(start,d['bytes'],UC_PROT_READ|UC_PROT_EXEC)
        uc.mem_write(start,self.mem.read(start,d['bytes']))
        hooks={v:k for k,v in self.profile['emulation_hooks'].items()}
        EXIT,DELAY,STACK,DEVICE=0x10000,0x11000,0x200000,0x300000
        for at in [*hooks,EXIT,DELAY]:map_range(at,4,UC_PROT_READ|UC_PROT_EXEC)
        map_range(STACK,65536,UC_PROT_READ|UC_PROT_WRITE)
        map_range(DEVICE,16384,UC_PROT_READ)
        uc.mem_write(DEVICE+0x268,struct.pack('<I',16))
        ptr=self.profile['delay_pointer_address'];map_range(ptr,4,UC_PROT_READ)
        uc.mem_write(ptr,struct.pack('<I',DELAY))
        uc.reg_write(UC_ARM_REG_SP,STACK+65536-64);uc.reg_write(UC_ARM_REG_LR,EXIT)
        regs=(UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)
        for reg,val in zip(regs,args):uc.reg_write(reg,val)
        trace=[];reads=0;done=False
        def write_guard(u,access,address,size,value,user):
            if not STACK<=address or address+size>STACK+65536:raise ValueError('Unexpected stock write outside emulated stack')
        def code(u,address,size,user):
            nonlocal reads,done
            if address==EXIT or address==stop:
                done=True;u.emu_stop();return
            if start<=address<end:return
            kind=hooks.get(address)
            if address==DELAY:trace.append(['busy_delay'])
            elif kind=='mcount':u.reg_write(UC_ARM_REG_SP,u.reg_read(UC_ARM_REG_SP)+4)
            elif kind=='printk':pass
            elif kind=='get_device':u.reg_write(UC_ARM_REG_R0,DEVICE)
            elif kind in ('read','write','bits','msleep'):
                vals=[u.reg_read(r) for r in regs]
                count={'read':1,'write':2,'bits':4,'msleep':1}[kind]
                trace.append([kind]+vals[:count])
                if kind=='read':
                    u.reg_write(UC_ARM_REG_R0,0 if reads<lock_after else 0x80000000);reads+=1
            else:raise ValueError('Unexpected execution outside selected stock function: '+hex(address))
            u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))
        uc.hook_add(UC_HOOK_CODE,code);uc.hook_add(UC_HOOK_MEM_WRITE,write_guard)
        try:uc.emu_start(start,0xffffffff,timeout=1000000,count=50000)
        except UcError as exc:raise ValueError('Stock trace sandbox violation: '+str(exc)) from exc
        if not done:raise ValueError('Stock trace exceeded bounded execution budget')
        return trace
