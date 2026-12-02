using System;
using System.IO;
using AsmResolver.IO;
using AsmResolver.PE.DotNet.Cil;
using AsmResolver.PE.DotNet.Metadata.Tables;
using Xunit;

namespace AsmResolver.PE.Tests.DotNet.Cil
{
    public class CilAssemblerTest
    {
        [Theory]
        [InlineData(CilCode.Ldc_I4, 1234L)]
        [InlineData(CilCode.Ldc_I4_S, 1234)]
        [InlineData(CilCode.Ldc_I8, 1234)]
        public void InvalidPrimitiveOperandShouldThrow(CilCode code, object operand)
        {
            var stream = new MemoryStream();
            var writer = new BinaryStreamWriter(stream);
            var assembler = new CilAssembler(writer, new MockOperandBuilder());

            Assert.ThrowsAny<ArgumentException>(() =>
                assembler.WriteInstruction(new CilInstruction(code.ToOpCode(), operand)));
        }

        [Fact]
        public void NoPrefixMetadata()
        {
            var opCode = CilCode.No.ToOpCode();
            Assert.True(opCode.IsValid);
            Assert.Equal(CilCode.No, opCode.Code);
            Assert.Equal(CilOpCodes.No, opCode);
            Assert.Equal("no.", opCode.Mnemonic);
            Assert.Equal(2, opCode.Size);
            Assert.Equal(CilOperandType.ShortInlineI, opCode.OperandType);
            Assert.Equal(CilOpCodeType.Prefix, opCode.OpCodeType);
            Assert.Equal(CilFlowControl.Meta, opCode.FlowControl);
            Assert.Equal(CilStackBehaviour.Pop0, opCode.StackBehaviourPop);
            Assert.Equal(CilStackBehaviour.Push0, opCode.StackBehaviourPush);
        }

        [Theory]
        [InlineData((byte) 0x07, "IL_0000: no. 7")]
        [InlineData((byte) 0x80, "IL_0000: no. 128")]
        public void NoPrefixRoundTrips(byte flags, string formatted)
        {
            var data = new byte[] { 0xFE, 0x19, flags, 0x8F, 0x01, 0x00, 0x00, 0x01 };
            var instructions = new CilDisassembler(new DataSegment(data).CreateReader()).ReadInstructions();

            Assert.Collection(instructions,
                prefix =>
                {
                    Assert.Equal(CilOpCodes.No, prefix.OpCode);
                    Assert.Equal(flags, Assert.IsType<byte>(prefix.Operand));
                    Assert.Equal(formatted, prefix.ToString());
                },
                next =>
                {
                    Assert.Equal(3, next.Offset);
                    Assert.Equal(CilOpCodes.Ldelema, next.OpCode);
                });

            var stream = new MemoryStream();
            var assembler = new CilAssembler(new BinaryStreamWriter(stream), new MockOperandBuilder());
            assembler.WriteInstructions(instructions);
            Assert.Equal(data, stream.ToArray());
        }

        [Fact]
        public void BranchTooFarAwayShouldThrow()
        {
            var stream = new MemoryStream();
            var writer = new BinaryStreamWriter(stream);
            var assembler = new CilAssembler(writer, new MockOperandBuilder());

            Assert.ThrowsAny<OverflowException>(() =>
                assembler.WriteInstruction(new CilInstruction(CilOpCodes.Br_S, new CilOffsetLabel(0x12345))));
            assembler.WriteInstruction(new CilInstruction(CilOpCodes.Br, new CilOffsetLabel(0x12345)));
        }

        [Fact]
        public void TooLargeLocalShouldThrow()
        {
            var stream = new MemoryStream();
            var writer = new BinaryStreamWriter(stream);
            var assembler = new CilAssembler(writer, new MockOperandBuilder());

            Assert.ThrowsAny<OverflowException>(() =>
                assembler.WriteInstruction(new CilInstruction(CilOpCodes.Ldloc_S, 0x12345)));
            assembler.WriteInstruction(new CilInstruction(CilOpCodes.Ldloc, 0x12345));
        }

        private sealed class MockOperandBuilder : ICilOperandBuilder
        {
            /// <inheritdoc />
            public int GetVariableIndex(object? operand) => Convert.ToInt32(operand);

            /// <inheritdoc />
            public int GetArgumentIndex(object? operand) => Convert.ToInt32(operand);

            /// <inheritdoc />
            public uint GetStringToken(object? operand) => Convert.ToUInt32(operand);

            /// <inheritdoc />
            public MetadataToken GetMemberToken(object? operand) =>
                operand is MetadataToken token
                    ? token
                    : MetadataToken.Zero;
        }
    }
}
