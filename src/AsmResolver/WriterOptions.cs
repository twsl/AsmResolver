using System;

namespace AsmResolver;

/// <summary>
/// Supplies synchronous callbacks for a writer or builder.
/// </summary>
/// <typeparam name="TContext">The working state available to the callbacks.</typeparam>
public sealed class WriterOptions<TContext>
{
    /// <summary>
    /// Occurs immediately before an operation starts.
    /// </summary>
    public event Action<WriterOperation, TContext>? BeforeOperation;

    /// <summary>
    /// Occurs immediately after an operation succeeds.
    /// </summary>
    public event Action<WriterOperation, TContext>? AfterOperation;

    /// <summary>
    /// Notifies listeners of an operation boundary. Custom builders can use this method to
    /// expose the same operation boundaries as the built-in builders.
    /// </summary>
    /// <param name="operation">The operation being performed.</param>
    /// <param name="before">Whether the operation is about to start.</param>
    /// <param name="context">The current working state.</param>
    public void Notify(WriterOperation operation, bool before, TContext context)
    {
        if (before)
            BeforeOperation?.Invoke(operation, context);
        else
            AfterOperation?.Invoke(operation, context);
    }
}
