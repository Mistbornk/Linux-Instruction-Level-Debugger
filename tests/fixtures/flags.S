/* POPF reloads whatever PUSHF saved, including a leaked trap flag. */
.text
.global _start, push_flags, push_flags16
_start:
    nop
push_flags:
    pushfq
    popfq
push_flags16:
    pushfw
    popfw
    nop
    mov $60, %eax
    xor %edi, %edi
    syscall
.section .note.GNU-stack,"",@progbits
