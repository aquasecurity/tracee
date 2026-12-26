package events

import (
	"strconv"

	"golang.org/x/sys/unix"

	pb "github.com/aquasecurity/tracee/api/v1beta1"
	"github.com/aquasecurity/tracee/common/logger"
	"github.com/aquasecurity/tracee/common/parsers"
	"github.com/aquasecurity/tracee/types/trace"
)

// Protobuf event parsing helper functions
// These work with pb.EventValue and modify the Value oneof field in-place

func setEventValueString(ev *pb.EventValue, value string) {
	ev.Value = &pb.EventValue_Str{Str: value}
}

func setEventValueInt32(ev *pb.EventValue, value int32) {
	setEventValueString(ev, strconv.FormatInt(int64(value), 10))
}

func setEventValueInt64(ev *pb.EventValue, value int64) {
	setEventValueString(ev, strconv.FormatInt(value, 10))
}

func parseDirfdAt(ev *pb.EventValue, dirfd int32) {
	if dirfd == unix.AT_FDCWD {
		setEventValueString(ev, "AT_FDCWD")
	}
}

func parseMMapProt(ev *pb.EventValue, prot uint64) {
	mmapProtArgument := parsers.ParseMmapProt(prot)
	setEventValueString(ev, mmapProtArgument.String())
}

func parseMMapProtSigned(ev *pb.EventValue, prot int32) {
	if prot < 0 {
		setEventValueInt32(ev, prot)
		return
	}
	parseMMapProt(ev, uint64(prot))
}

func parseSocketDomainArgument(ev *pb.EventValue, domain int32) {
	if domain < 0 {
		setEventValueInt32(ev, domain)
		return
	}
	socketDomainArgument, err := parsers.ParseSocketDomainArgument(uint64(domain))
	if err != nil {
		setEventValueInt32(ev, domain)
		return
	}
	setEventValueString(ev, socketDomainArgument)
}

func parseSocketType(ev *pb.EventValue, typ int32) {
	if typ < 0 {
		setEventValueInt32(ev, typ)
		return
	}
	socketTypeArgument, err := parsers.ParseSocketType(uint64(typ))
	if err != nil {
		setEventValueInt32(ev, typ)
		return
	}
	setEventValueString(ev, socketTypeArgument.String())
}

func parseInodeMode(ev *pb.EventValue, mode uint64) {
	inodeModeArgument, err := parsers.ParseInodeMode(mode)
	if err != nil {
		setEventValueString(ev, strconv.FormatUint(mode, 10))
		return
	}
	setEventValueString(ev, inodeModeArgument.String())
}

func parseBPFProgType(ev *pb.EventValue, progType int32) {
	if progType < 0 {
		setEventValueInt32(ev, progType)
		return
	}
	bpfProgTypeArgument, err := parsers.ParseBPFProgType(uint64(progType))
	if err != nil {
		setEventValueInt32(ev, progType)
		return
	}
	setEventValueString(ev, bpfProgTypeArgument.String())
}

func parseCapability(ev *pb.EventValue, capability int32) {
	if capability < 0 {
		setEventValueInt32(ev, capability)
		return
	}
	capabilityFlagArgument, err := parsers.ParseCapability(uint64(capability))
	if err != nil {
		setEventValueInt32(ev, capability)
		return
	}
	setEventValueString(ev, capabilityFlagArgument)
}

func parseMemProtAlert(ev *pb.EventValue, alert uint32) {
	setEventValueString(ev, trace.MemProtAlert(alert).String())
}

func parseSyscall(ev *pb.EventValue, id int32) {
	def, ok := CoreEvents[ID(id)]
	if !ok || !def.IsSyscall() {
		setEventValueInt32(ev, id)
		return
	}
	setEventValueString(ev, def.GetName())
}

func parsePtraceRequestArgument(ev *pb.EventValue, req int64) {
	if req < 0 {
		setEventValueInt64(ev, req)
		return
	}
	ptraceRequestArgument, err := parsers.ParsePtraceRequestArgument(uint64(req))
	if err != nil {
		setEventValueInt64(ev, req)
		return
	}
	setEventValueString(ev, ptraceRequestArgument)
}

func parsePrctlOption(ev *pb.EventValue, option int32) {
	if option < 0 {
		setEventValueInt32(ev, option)
		return
	}
	prctlOptionArgument, err := parsers.ParsePrctlOption(uint64(option))
	if err != nil {
		setEventValueInt32(ev, option)
		return
	}
	setEventValueString(ev, prctlOptionArgument)
}

func parseSocketcallCall(ev *pb.EventValue, call int32) {
	if call < 0 {
		setEventValueInt32(ev, call)
		return
	}
	socketCallArgument, err := parsers.ParseSocketcallCall(uint64(call))
	if err != nil {
		setEventValueInt32(ev, call)
		return
	}
	setEventValueString(ev, socketCallArgument)
}

func parseAccessMode(ev *pb.EventValue, mode int32) {
	if mode < 0 {
		setEventValueInt32(ev, mode)
		return
	}
	accessModeArgument, err := parsers.ParseAccessMode(uint64(mode))
	if err != nil {
		setEventValueInt32(ev, mode)
		return
	}
	setEventValueString(ev, accessModeArgument)
}

func parseFaccessatFlag(ev *pb.EventValue, flags int32) {
	if flags < 0 {
		setEventValueInt32(ev, flags)
		return
	}
	faccessatFlagArgument, err := parsers.ParseFaccessatFlag(uint64(flags))
	if err != nil {
		setEventValueInt32(ev, flags)
		return
	}
	setEventValueString(ev, faccessatFlagArgument)
}

func parseFchmodatFlag(ev *pb.EventValue, flags int32) {
	if flags < 0 {
		setEventValueInt32(ev, flags)
		return
	}
	fchmodatFlagArgument, err := parsers.ParseFchmodatFlag(uint64(flags))
	if err != nil {
		setEventValueInt32(ev, flags)
		return
	}
	setEventValueString(ev, fchmodatFlagArgument)
}

func parseExecveatFlag(ev *pb.EventValue, flags int32) {
	if flags < 0 {
		setEventValueInt32(ev, flags)
		return
	}
	execFlagArgument, err := parsers.ParseExecveatFlag(uint64(flags))
	if err != nil {
		setEventValueInt32(ev, flags)
		return
	}
	setEventValueString(ev, execFlagArgument)
}

func parseOpenFlagArgument(ev *pb.EventValue, flags int32) {
	if flags < 0 {
		setEventValueInt32(ev, flags)
		return
	}
	openFlagArgument, err := parsers.ParseOpenFlagArgument(uint64(flags))
	if err != nil {
		setEventValueInt32(ev, flags)
		return
	}
	setEventValueString(ev, openFlagArgument)
}

func parseCloneFlags(ev *pb.EventValue, flags uint64) {
	cloneFlagArgument, err := parsers.ParseCloneFlags(flags)
	if err != nil {
		setEventValueString(ev, strconv.FormatUint(flags, 10))
		return
	}
	setEventValueString(ev, cloneFlagArgument)
}

func parseBPFCmd(ev *pb.EventValue, cmd int32) {
	if cmd < 0 {
		setEventValueInt32(ev, cmd)
		return
	}
	bpfCommandArgument, err := parsers.ParseBPFCmd(uint64(cmd))
	if err != nil {
		setEventValueInt32(ev, cmd)
		return
	}
	setEventValueString(ev, bpfCommandArgument)
}

func parseKernelReadType(ev *pb.EventValue, readFileId int32) {
	setEventValueString(ev, trace.KernelReadType(readFileId).String())
}

func parseSocketLevel(ev *pb.EventValue, level int32) {
	if level < 0 {
		setEventValueInt32(ev, level)
		return
	}
	socketLevelArgument, err := parsers.ParseSocketLevel(uint64(level))
	if err != nil {
		setEventValueInt32(ev, level)
		return
	}
	setEventValueString(ev, socketLevelArgument.String())
}

func parseGetSocketOption(ev *pb.EventValue, opt int32, evtID ID) {
	if opt < 0 {
		setEventValueInt32(ev, opt)
		return
	}
	var optionNameArgument parsers.SocketOptionArgument
	var err error
	if evtID == Getsockopt {
		optionNameArgument, err = parsers.ParseGetSocketOption(uint64(opt))
	} else {
		optionNameArgument, err = parsers.ParseSetSocketOption(uint64(opt))
	}
	if err == nil {
		setEventValueString(ev, optionNameArgument.String())
	} else {
		setEventValueInt32(ev, opt)
	}
}

func parseFsNotifyObjType(ev *pb.EventValue, objType uint64) {
	fsNotifyObjTypeArgument, err := parsers.ParseFsNotifyObjType(objType)
	if err != nil {
		setEventValueString(ev, strconv.FormatUint(objType, 10))
		return
	}
	setEventValueString(ev, fsNotifyObjTypeArgument.String())
}

func parseBpfHelpersUsage(ev *pb.EventValue, helpersList []uint64) {
	var usedHelpers []string

	for i := 0; i < len(helpersList)*64; i++ {
		if (helpersList[i/64] & (1 << (i % 64))) > 0 {
			// helper number <i> is used. get its name from libbpfgo
			bpfHelper, err := parsers.ParseBPFFunc(uint64(i))
			if err != nil {
				usedHelpers = append(usedHelpers, strconv.FormatInt(int64(i), 10))
				continue
			}
			usedHelpers = append(usedHelpers, bpfHelper.String())
		}
	}

	ev.Value = &pb.EventValue_StrArray{StrArray: &pb.StringArray{Value: usedHelpers}}
}

func parseBpfAttachType(ev *pb.EventValue, attachType int32) {
	var attTypeName string

	switch attachType {
	case 0:
		attTypeName = "raw_tracepoint"
	case 1:
		attTypeName = "tracepoint"
	case 2:
		attTypeName = "kprobe"
	case 3:
		attTypeName = "kretprobe"
	case 4:
		attTypeName = "uprobe"
	case 5:
		attTypeName = "uretprobe"
	default:
		attTypeName = strconv.FormatInt(int64(attachType), 10)
		logger.Errorw("Unknown attach_type got from bpf_attach event", "attach_type", attachType)
	}

	setEventValueString(ev, attTypeName)
}

func parseMmapFlags(ev *pb.EventValue, flags uint64) {
	mmapFlagsArgument := parsers.ParseMmapFlags(flags)
	setEventValueString(ev, mmapFlagsArgument.String())
}

func parseMmapFlagsSigned(ev *pb.EventValue, flags int32) {
	if flags < 0 {
		setEventValueInt32(ev, flags)
		return
	}
	parseMmapFlags(ev, uint64(flags))
}

func parseNamespaceType(ev *pb.EventValue, nstype int32) {
	if nstype < 0 {
		setEventValueInt32(ev, nstype)
		return
	}
	namespaceTypeArgument := parsers.ParseNamespaceType(uint64(nstype))
	setEventValueString(ev, namespaceTypeArgument.String())
}
