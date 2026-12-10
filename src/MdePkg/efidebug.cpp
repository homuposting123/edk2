#include <efi.hpp>
extern "C" {
	#include <Library/SerialPortLib.h>
	#include <Library/RegisterFilterLib.h>
}

static BOOLEAN debug_serial_enabled = TRUE; // Each EFI image has its own instance.

extern "C" VOID EFIAPI
DebugPrintDisableSerial (VOID)
{
  debug_serial_enabled = FALSE;
}

static VOID
debug_serial_write (
  IN CHAR8 *Buffer
  )
{
  if (Buffer == NULL) {
    return;
  }

  DebugSerialWrite ((UINT8 *)Buffer, AsciiStrLen (Buffer));
}

extern "C" UINT32
EFIAPI
GetDebugPrintErrorLevel (
  VOID
  )
{ 
  return PcdGet32 (PcdDebugPrintErrorLevel);
}

extern "C" BOOLEAN
EFIAPI
DebugPrintEnabled (
  VOID
  )
{
  return (BOOLEAN)((PcdGet8 (PcdDebugPropertyMask) & DEBUG_PROPERTY_DEBUG_PRINT_ENABLED) != 0);
}

extern "C" BOOLEAN EFIAPI DebugCodeEnabled (VOID)
{
  return (BOOLEAN)((PcdGet8(PcdDebugPropertyMask) & DEBUG_PROPERTY_DEBUG_CODE_ENABLED) != 0);
}


extern "C" BOOLEAN EFIAPI DebugAssertEnabled (VOID)
{
  return (BOOLEAN)((PcdGet8(PcdDebugPropertyMask) & DEBUG_PROPERTY_DEBUG_ASSERT_ENABLED) != 0);
}

extern "C" VOID
DebugPrintMarker (
  IN  UINTN        ErrorLevel,
  IN  CONST CHAR8  *Format,
  IN  VA_LIST      VaListMarker,
  IN  BASE_LIST    BaseListMarker
  )
{
  CHAR8  Buffer[MAX_DEBUG_MESSAGE_LENGTH]; 
  ASSERT (Format != NULL); 
  if (!debug_serial_enabled || (ErrorLevel & GetDebugPrintErrorLevel ()) == 0) {
    return;
  } 
  if (BaseListMarker == NULL) {
    AsciiVSPrint (Buffer, sizeof (Buffer), Format, VaListMarker);
  } else {
    AsciiBSPrint (Buffer, sizeof (Buffer), Format, BaseListMarker);
  }
  debug_serial_write (Buffer);
}

extern "C" VOID
EFIAPI
DebugVPrint (
  IN  UINTN        ErrorLevel,
  IN  CONST CHAR8  *Format,
  IN  VA_LIST      VaListMarker
  )
{
  DebugPrintMarker(ErrorLevel, Format, VaListMarker, NULL);
}

extern "C" BOOLEAN
EFIAPI
DebugPrintLevelEnabled (
  IN  CONST UINTN  ErrorLevel
  )
{
  return (BOOLEAN)((ErrorLevel & PcdGet32 (PcdFixedDebugPrintErrorLevel)) != 0);
}

extern "C" VOID
EFIAPI
DebugPrint (
  IN  UINTN        ErrorLevel,
  IN  CONST CHAR8  *Format,
  ...
  )
{
  VA_LIST  Marker;

  VA_START (Marker, Format);
  DebugVPrint (ErrorLevel, Format, Marker);
  VA_END (Marker);
}
