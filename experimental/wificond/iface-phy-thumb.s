.syntax unified
.thumb
push {r4,r5,r6,r7,lr}
sub sp, sp, #196
mov r4,r0
ldrb r2,[r1]
lsls r3,r2,#31
bmi long_name
lsrs r6,r2,#1
adds r5,r1,#1
b name_ready
long_name:
ldr r6,[r1,#4]
ldr r5,[r1,#8]
name_ready:
cmp r6,#1
blo fail
cmp r6,#15
bhi fail
mov r0,sp
adr r1,prefix
movs r2,#15
copy_prefix:
ldrb r3,[r1],#1
strb r3,[r0],#1
subs r2,#1
bne copy_prefix
copy_name:
ldrb r3,[r5],#1
cmp r3,#0
beq fail
cmp r3,#47
beq fail
strb r3,[r0],#1
subs r6,#1
bne copy_name
movs r2,#10
copy_suffix:
ldrb r3,[r1],#1
strb r3,[r0],#1
subs r2,#1
bne copy_suffix
mov r0,sp
add r1,sp,#64
movs r2,#127
blx 0x118ec
cmp r0,#1
blt fail
cmp r0,#127
bge fail
add r1,sp,#64
adds r1,r0
mov r2,r1
back_digits:
ldrb r3,[r2,#-1]!
cmp r3,#48
blo check_phy
cmp r3,#57
bhi check_phy
add r0,sp,#64
cmp r2,r0
bls fail
b back_digits
check_phy:
adds r5,r2,#1
cmp r5,r1
beq fail
add r0,sp,#67
cmp r2,r0
blo fail
cmp r3,#121
bne fail
ldrb r3,[r2,#-1]
cmp r3,#104
bne fail
ldrb r3,[r2,#-2]
cmp r3,#112
bne fail
ldrb r3,[r2,#-3]
cmp r3,#47
bne fail
movs r0,#0
movs r6,#10
parse_digits:
ldrb r3,[r5],#1
subs r3,#48
umull r0,r7,r0,r6
adds r0,r0,r3
adc r7,r7,#0
cmp r7,#0
bne fail
cmp r5,r1
bne parse_digits
str r0,[r4,#36]
movs r0,#1
b done
fail:
movs r0,#0
done:
add sp,sp,#196
pop {r4,r5,r6,r7,pc}
.align 2
prefix:
.ascii "/sys/class/net//phy80211"
.byte 0
