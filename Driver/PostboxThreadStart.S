# Postbox thread-entry start thunk (E2).
#
# PsCreateSystemThread starts this stub with the Windows x64 ABI:
#   RCX = pointer to PostboxThreadStartContext
#
# The context carries the real start routine, its context, and the nt address
# that SystemThreadScanner expects in ETHREAD.Win32StartAddress. The stub runs
# on the new thread before the real entry, patches its own ETHREAD field, then
# tail-jumps to the real routine with the original context in RCX. No thread
# lookup, handle, or reference is used.
#
# ETHREAD embeds KTHREAD at offset 0; gs:[0x188] is KPCR.Prcb.CurrentThread.
# Win32StartAddress is _ETHREAD+0x4D0 on 19041 (verified on the clone).

    .text
    .globl PostboxThreadStart
PostboxThreadStart:
    movq %gs:0x188, %rax            # current ETHREAD/KTHREAD
    movq 0x10(%rcx), %rdx           # SpoofTarget
    movq %rdx, 0x4D0(%rax)          # ETHREAD.Win32StartAddress
    movq 0x08(%rcx), %rdx           # RealContext
    movq 0x00(%rcx), %rax           # RealStart
    movq %rdx, %rcx
    jmp *%rax
