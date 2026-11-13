#include <efi.hpp>

static volatile UINTN  mDeadLoopComparator = 0;

extern "C" VOID EFIAPI CpuDeadLoop(VOID) {
  volatile UINTN  Index;
  for (Index = mDeadLoopComparator; Index == mDeadLoopComparator;) {
    __asm__("pause");
  }
}

extern "C" UINT16 EFIAPI ReadUnaligned16 (IN CONST UINT16  *Buffer)
{
  volatile UINT8  LowerByte;
  volatile UINT8  HigherByte;

  ASSERT (Buffer != NULL);

  LowerByte  = ((UINT8 *)Buffer)[0];
  HigherByte = ((UINT8 *)Buffer)[1];

  return (UINT16)(LowerByte | (HigherByte << 8));
}

extern "C" UINT32 EFIAPI ReadUnaligned32(IN CONST UINT32  *Buffer)
{
  UINT16  LowerBytes;
  UINT16  HigherBytes;
  ASSERT (Buffer != NULL);
  LowerBytes  = ReadUnaligned16 ((UINT16 *)Buffer);
  HigherBytes = ReadUnaligned16 ((UINT16 *)Buffer + 1);
  return (UINT32)(LowerBytes | (HigherBytes << 16));
}

extern "C" VOID
EFIAPI
MemoryFence (
  VOID
  )
{
  // This is a little bit of overkill and it is more about the compiler that it is
  // actually processor synchronization. This is like the _ReadWriteBarrier
  // Microsoft specific intrinsic
  __asm__ __volatile__ ("":::"memory");
}

extern "C" UINT32
EFIAPI
MmioRead32 (
  IN      UINTN  Address
  )
{
  UINT32   Value;
  ASSERT ((Address & 3) == 0);
   
  MemoryFence ();
  Value = *(volatile UINT32 *)Address;
  MemoryFence ();
  return Value;
}

extern "C" UINT32
EFIAPI
MmioWrite32 (
  IN      UINTN   Address,
  IN      UINT32  Value
  )
{
  BOOLEAN  Flag;

  ASSERT ((Address & 3) == 0);
  MemoryFence ();
  *(volatile UINT32 *)Address = Value;
  MemoryFence ();
  return Value;
}


EFI_GUID gEfiMpServiceProtocolGuid = {0x3fdda605, 0xa76e, 0x4f46, {0xad, 0x29, 0x12, 0xf4, 0x53, 0x1b, 0x3d, 0x08}};
EFI_GUID gEfiLoadedImageProtocolGuid = { 0x5B1B31A1, 0x9562, 0x11d2, {0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B } }; 
EFI_GUID gEfiSimpleFileSystemProtocolGuid  =  { 0x964e5b22, 0x6459, 0x11d2, {0x8e, 0x39, 0x0, 0xa0, 0xc9, 0x69, 0x72, 0x3b } };
EFI_GUID gEfiFileInfoGuid                  = { 0x09576E92, 0x6D3F, 0x11D2, { 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B }};

EFI_SYSTEM_TABLE  *gST = nullptr;
EFI_BOOT_SERVICES *gBS = nullptr;
EFI_RUNTIME_SERVICES *gRT = nullptr;
EFI_HANDLE gImageHandle = NULL;