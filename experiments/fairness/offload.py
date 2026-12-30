# offload.py IF...: switch segmentation and checksum offload off (ethtool -K IF tso off gso off gro off tx off rx off)
import fcntl, socket, struct, sys, array
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for name in sys.argv[1:]:
    for cmd in (0x1f, 0x24, 0x2c, 0x17, 0x15):  # STSO SGSO SGRO STXCSUM SRXCSUM
        v = array.array('B', struct.pack('II', cmd, 0))
        try:
            fcntl.ioctl(s, 0x8946, struct.pack('16sP16x', name.encode(), v.buffer_info()[0]))
        except OSError as e:
            print('offload', name, hex(cmd), e)
