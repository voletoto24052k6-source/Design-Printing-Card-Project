-- Chạy MỘT lần trên CSDL hiện có
USE PRINTCARD;
GO
ALTER TABLE PAYMENT ADD paidAmount DECIMAL(18,0) NOT NULL CONSTRAINT DF_PAYMENT_paid DEFAULT 0;
GO
-- đơn cũ ở trạng thái Paid nghĩa là đã nhận cọc 40%
UPDATE PAYMENT SET paidAmount = ROUND(total * 0.4, 0) WHERE state = 'Paid';
GO
CREATE TABLE SEPAY_TRANSACTION (
    sepayID    BIGINT        NOT NULL PRIMARY KEY,
    orderID    INT           NOT NULL REFERENCES [ORDER](orderID) ON DELETE CASCADE,
    amount     DECIMAL(18,0) NOT NULL,
    receivedAt DATETIME2(0)  NOT NULL DEFAULT SYSDATETIME()
);
GO