using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Mini_SSO.Common;
using Mini_SSO.Common.Exceptions;
using Mini_SSO.Middleware;
using Serilog;
using Serilog.Core;
using Serilog.Events;

namespace Mini_SSO.Tests;

/// <summary>
/// 記錄不能被「預期內的拒絕」洗版：密碼打錯是使用者的事，不該在記錄裡長得跟
/// 程式壞掉一樣。同時也不能矯枉過正，把真正的錯誤一起關掉。
/// </summary>
public class LoggingTests
{
    private sealed class CollectingSink : ILogEventSink
    {
        public List<LogEvent> Events { get; } = [];

        public void Emit(LogEvent logEvent) => Events.Add(logEvent);
    }

    private sealed class ListLogger<T> : ILogger<T>
    {
        public List<(LogLevel Level, Exception? Exception, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) => Entries.Add((logLevel, exception, formatter(state, exception)));
    }

    private static (Serilog.ILogger Logger, CollectingSink Sink) CreateConfiguredLogger()
    {
        var sink = new CollectingSink();
        var logger = LoggingSetup.Configure(new LoggerConfiguration()).WriteTo.Sink(sink).CreateLogger();
        return (logger, sink);
    }

    [Fact]
    public void FrameworkExceptionMiddleware_DoesNotLogItsOwnErrorEntry()
    {
        var (logger, sink) = CreateConfiguredLogger();

        logger
            .ForContext(Constants.SourceContextPropertyName, LoggingSetup.ExceptionHandlerMiddlewareCategory)
            .Error(new DomainValidationException("wrong password"), "An unhandled exception has occurred while executing the request.");

        Assert.Empty(sink.Events);
    }

    [Theory]
    [InlineData("Mini_SSO.Middleware.GlobalExceptionHandler")] // 真正的錯誤由我們自己的 handler 記
    [InlineData("Microsoft.AspNetCore.Server.Kestrel")] // 回應已經開始送之後才出的錯
    [InlineData("Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckMiddleware")] // 同一個命名空間的鄰居不受影響
    [InlineData("Microsoft.EntityFrameworkCore.Database.Command")]
    public void ErrorsFromEverywhereElse_AreStillLogged(string category)
    {
        var (logger, sink) = CreateConfiguredLogger();

        logger.ForContext(Constants.SourceContextPropertyName, category).Error(new InvalidOperationException("boom"), "failed");

        var logged = Assert.Single(sink.Events);
        Assert.Equal(LogEventLevel.Error, logged.Level);
        Assert.NotNull(logged.Exception);
    }

    private static async Task<(ListLogger<GlobalExceptionHandler> Logger, int Status)> HandleAsync(Exception exception)
    {
        var logger = new ListLogger<GlobalExceptionHandler>();
        var context = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider(),
        };
        context.Request.Path = "/api/auth";
        context.Response.Body = new MemoryStream();

        var handled = await new GlobalExceptionHandler(logger).TryHandleAsync(context, exception, CancellationToken.None);

        Assert.True(handled);
        return (logger, context.Response.StatusCode);
    }

    public static TheoryData<Exception, int> ExpectedRejections =>
        new()
        {
            { new DomainValidationException("使用者帳號或是密碼錯誤"), 400 },
            { new DomainNotFoundException("User", "someone"), 404 },
            { new TooManyRequestsException("locked", 600), 429 },
        };

    [Theory]
    [MemberData(nameof(ExpectedRejections))]
    public async Task ExpectedRejections_AreLoggedAsOneInformationLine_WithoutStackTrace(Exception exception, int status)
    {
        var (logger, actualStatus) = await HandleAsync(exception);

        Assert.Equal(status, actualStatus);
        var entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Null(entry.Exception);
        // 記的是「哪一類拒絕」，不是例外訊息本身（訊息可能帶有使用者輸入）。
        Assert.Contains(exception.GetType().Name, entry.Message);
    }

    [Fact]
    public async Task UnexpectedException_IsLoggedAsError_WithTheException()
    {
        var boom = new InvalidOperationException("database is on fire");

        var (logger, status) = await HandleAsync(boom);

        Assert.Equal(500, status);
        var entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Error, entry.Level);
        Assert.Same(boom, entry.Exception);
    }
}
