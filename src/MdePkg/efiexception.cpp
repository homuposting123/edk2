#include <efi.hpp>
#include <Library/BaseLib.h> 

extern "C" uint32_t gCetFlag = 0;

extern "C" void EFIAPI InternalAssertJumpBuffer(BASE_LIBRARY_JUMP_BUFFER  *JumpBuffer)
{
  ASSERT (JumpBuffer != NULL);
  ASSERT (((UINTN)JumpBuffer & (BASE_LIBRARY_JUMP_BUFFER_ALIGNMENT - 1)) == 0);
}

//PcdGet32 (PcdControlFlowEnforcementPropertyMask))
 extern "C"  [[gnu::noinline, gnu::naked]] void EFIAPI InternalLongJump(BASE_LIBRARY_JUMP_BUFFER  *JumpBuffer, UINTN  Value){
	asm volatile(
		"mov     eax, [rip + gCetFlag]	\n"
		"test    eax, eax		\n"
		"jz      CetDone		\n"
		"mov     rax, cr4		\n"
		"bt      eax, 23		\n"                    
		"jnc     CetDone		\n"
		"push    rdx			\n"                           
		"mov     rdx, [rcx + 0xF8] \n"            
		"rdsspq  rax			 \n"
		"sub     rdx, rax		 \n"                     
		"mov     rax, rdx		 \n"                     
		"shr     rax, 3			 \n"                        
		"incsspq rax			 \n"
		"pop     rdx			 \n"                         
	"CetDone:\n"
		"mov     rbx, [rcx]		 	\n"
		"mov     rsp, [rcx + 8]		\n"
		"mov     rbp, [rcx + 0x10]	\n"
		"mov     rdi, [rcx + 0x18]	\n"
		"mov     rsi, [rcx + 0x20]	\n"
		"mov     r12, [rcx + 0x28]	\n"
		"mov     r13, [rcx + 0x30]	\n"
		"mov     r14, [rcx + 0x38]	\n"
		"mov     r15, [rcx + 0x40]	\n"
		"ldmxcsr [rcx + 0x50]	\n"
		"movdqu  xmm6,  [rcx + 0x58]	\n"
		"movdqu  xmm7,  [rcx + 0x68]	\n"
		"movdqu  xmm8,  [rcx + 0x78]	\n"
		"movdqu  xmm9,  [rcx + 0x88]	\n"
		"movdqu  xmm10, [rcx + 0x98]	\n"
		"movdqu  xmm11, [rcx + 0xA8]	\n"
		"movdqu  xmm12, [rcx + 0xB8]	\n"
		"movdqu  xmm13, [rcx + 0xC8]	\n"
		"movdqu  xmm14, [rcx + 0xD8]	\n"
		"movdqu  xmm15, [rcx + 0xE8]	\n"
		"mov     rax, rdx           	\n"   
		"jmp     qword ptr [rcx + 0x48]		\n"
	); 
}

extern "C" void EFIAPI LongJump(BASE_LIBRARY_JUMP_BUFFER  *JumpBuffer, UINTN Value)
{
  InternalAssertJumpBuffer (JumpBuffer);
  ASSERT (Value != 0);
  gCetFlag = PcdGet32(PcdControlFlowEnforcementPropertyMask);
  InternalLongJump (JumpBuffer, Value);
}