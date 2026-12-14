-- Tạo lại CSDL từ đầu (cấu trúc đã thay đổi: tách nhân viên thành 3 vai trò)
IF DB_ID(N'PRINTCARD') IS NULL
    CREATE DATABASE PRINTCARD
GO

USE PRINTCARD;
GO

CREATE TABLE PRODUCT_TYPE (
    productID    INT IDENTITY(1,1) CONSTRAINT PK_PRODUCT_TYPE PRIMARY KEY,
    productName  NVARCHAR(100) NOT NULL,
    info         NVARCHAR(500) NULL
);
GO

CREATE TABLE TEMPLATE (
    designID     INT IDENTITY(1,1) CONSTRAINT PK_TEMPLATE PRIMARY KEY,
    designName   NVARCHAR(100) NOT NULL,
    imageUrl     NVARCHAR(300) NULL,
    content      NVARCHAR(MAX) NULL,
    basePrice    DECIMAL(18,0) NOT NULL CONSTRAINT DF_TEMPLATE_price DEFAULT 0,
    info         NVARCHAR(500) NULL,
    productID    INT NOT NULL,
    isActive     BIT           NOT NULL CONSTRAINT DF_TEMPLATE_isActive DEFAULT 1,  -- 0 = ngừng sử dụng (xóa mềm)
    designerID   INT           NULL,          -- nhân viên thiết kế tạo/quản lí mẫu
    designerRole VARCHAR(20)   NULL,          -- luôn là 'Designer' khi có designerID
    CONSTRAINT CK_TEMPLATE_price   CHECK (basePrice >= 0),
    CONSTRAINT CK_TEMPLATE_designer CHECK (
        (designerID IS NULL AND designerRole IS NULL) OR
        (designerID IS NOT NULL AND designerRole = 'Designer')),
    CONSTRAINT CK_TEMPLATE_content CHECK (content IS NULL OR ISJSON(content) = 1),
    CONSTRAINT FK_TEMPLATE_PRODUCT_TYPE FOREIGN KEY (productID)
        REFERENCES PRODUCT_TYPE(productID)
);
GO


CREATE TABLE ACCOUNT (
    accountID  INT IDENTITY(1,1) CONSTRAINT PK_ACCOUNT PRIMARY KEY,
    username   VARCHAR(50)   NOT NULL CONSTRAINT UQ_ACCOUNT_username UNIQUE,
    [password] VARCHAR(255)  NOT NULL,      -- lưu mật khẩu đã băm (hash)
    email      VARCHAR(100)  NOT NULL CONSTRAINT UQ_ACCOUNT_email UNIQUE,
    role       VARCHAR(20)   NOT NULL,      -- Admin / Designer / OrderStaff / CustomerCare / Customer
    isActive   BIT           NOT NULL CONSTRAINT DF_ACCOUNT_isActive DEFAULT 1,   -- 0 = khóa tài khoản
    createdAt  DATETIME2(0)  NOT NULL CONSTRAINT DF_ACCOUNT_createdAt DEFAULT SYSDATETIME(),
    CONSTRAINT CK_ACCOUNT_role  CHECK (role IN ('Admin','Designer','OrderStaff','CustomerCare','Customer')),
    CONSTRAINT CK_ACCOUNT_email CHECK (email LIKE '%_@_%._%'),
    CONSTRAINT UQ_ACCOUNT_id_role UNIQUE (accountID, role)
);
GO

CREATE TABLE CUSTOMER (
    customerID INT IDENTITY(1,1) CONSTRAINT PK_CUSTOMER PRIMARY KEY,
    accountID  INT           NOT NULL CONSTRAINT UQ_CUSTOMER_account UNIQUE,
    role       VARCHAR(20)   NOT NULL CONSTRAINT DF_CUSTOMER_role DEFAULT 'Customer',
    fullName   NVARCHAR(100) NOT NULL,
    phone      VARCHAR(15)   NULL,
    address    NVARCHAR(300) NULL,
    CONSTRAINT CK_CUSTOMER_role CHECK (role = 'Customer'),
    CONSTRAINT FK_CUSTOMER_ACCOUNT FOREIGN KEY (accountID, role)
        REFERENCES ACCOUNT(accountID, role)
);
GO

CREATE TABLE EMPLOYEE (
    employeeID INT IDENTITY(1,1) CONSTRAINT PK_EMPLOYEE PRIMARY KEY,
    accountID  INT           NOT NULL CONSTRAINT UQ_EMPLOYEE_account UNIQUE,
    role       VARCHAR(20)   NOT NULL,      -- Designer: NV thiết kế | OrderStaff: NV xử lí đơn & thanh toán | CustomerCare: NV chăm sóc khách hàng
    fullName   NVARCHAR(100) NOT NULL,
    phone      VARCHAR(15)   NOT NULL,
    address    NVARCHAR(255) NULL,
    position   NVARCHAR(50)  NULL,
    hireDate   DATE          NULL,
    CONSTRAINT CK_EMPLOYEE_role CHECK (role IN ('Designer','OrderStaff','CustomerCare')),
    CONSTRAINT UQ_EMPLOYEE_id_role UNIQUE (employeeID, role),
    CONSTRAINT FK_EMPLOYEE_ACCOUNT FOREIGN KEY (accountID, role)
        REFERENCES ACCOUNT(accountID, role)
);
GO

-- Mẫu thiết kế chỉ do nhân viên thiết kế (Designer) tạo/quản lí
ALTER TABLE TEMPLATE ADD CONSTRAINT FK_TEMPLATE_DESIGNER FOREIGN KEY (designerID, designerRole)
    REFERENCES EMPLOYEE(employeeID, role);
GO

CREATE TABLE ADMIN (
    adminID    INT IDENTITY(1,1) CONSTRAINT PK_ADMIN PRIMARY KEY,
    accountID  INT           NOT NULL CONSTRAINT UQ_ADMIN_account UNIQUE,
    role       VARCHAR(20)   NOT NULL CONSTRAINT DF_ADMIN_role DEFAULT 'Admin',
    fullName   NVARCHAR(100) NOT NULL,
    phone      VARCHAR(15)   NULL,
    createdAt  DATETIME2(0)  NOT NULL CONSTRAINT DF_ADMIN_createdAt DEFAULT SYSDATETIME(),
    CONSTRAINT CK_ADMIN_role CHECK (role = 'Admin'),
    CONSTRAINT FK_ADMIN_ACCOUNT FOREIGN KEY (accountID, role)
        REFERENCES ACCOUNT(accountID, role)
);
GO

CREATE TABLE CUSTOM_DESIGN (
    designID       INT IDENTITY(1,1) CONSTRAINT PK_CUSTOM_DESIGN PRIMARY KEY,
    content        NVARCHAR(MAX) NULL,
    imageUrl       NVARCHAR(300) NULL,
    templateID     INT NOT NULL,              -- tham chiếu TEMPLATE.designID
    customerID     INT NOT NULL,
    CONSTRAINT CK_CUSTOM_DESIGN_content CHECK (content IS NULL OR ISJSON(content) = 1),
    CONSTRAINT FK_CUSTOM_DESIGN_TEMPLATE FOREIGN KEY (templateID)
        REFERENCES TEMPLATE(designID),
    CONSTRAINT FK_CUSTOM_DESIGN_CUSTOMER FOREIGN KEY (customerID)
        REFERENCES CUSTOMER(customerID)
);
GO

CREATE TABLE [ORDER] (
    orderID        INT IDENTITY(1,1) CONSTRAINT PK_ORDER PRIMARY KEY,
    orderDate      DATETIME2(0)  NOT NULL CONSTRAINT DF_ORDER_date  DEFAULT SYSDATETIME(),
    address        NVARCHAR(300) NOT NULL,
    state          VARCHAR(20)   NOT NULL CONSTRAINT DF_ORDER_state DEFAULT 'Pending',
    basePrice      DECIMAL(18,0) NOT NULL CONSTRAINT DF_ORDER_price DEFAULT 0,
    customerID     INT           NOT NULL,
    CONSTRAINT CK_ORDER_state CHECK (state IN ('Pending','Processing','Shipping','Delivered','Cancelled')),
    CONSTRAINT CK_ORDER_price CHECK (basePrice >= 0),
    CONSTRAINT FK_ORDER_CUSTOMER FOREIGN KEY (customerID)
        REFERENCES CUSTOMER(customerID)
);
GO

CREATE TABLE ORDER_STATUS_HISTORY (
    historyID    INT IDENTITY(1,1) CONSTRAINT PK_ORDER_STATUS_HISTORY PRIMARY KEY,
    orderID      INT          NOT NULL,
    newState     VARCHAR(20)  NOT NULL,
    changedTime  DATETIME2(0) NOT NULL CONSTRAINT DF_HISTORY_time DEFAULT SYSDATETIME(),
    employeeID   INT          NULL,           -- NULL = hệ thống / khách hàng tự thao tác
    employeeRole VARCHAR(20)  NULL,           -- luôn là 'OrderStaff' khi có employeeID
    CONSTRAINT CK_HISTORY_role CHECK (
        (employeeID IS NULL AND employeeRole IS NULL) OR
        (employeeID IS NOT NULL AND employeeRole = 'OrderStaff')),
    CONSTRAINT CK_HISTORY_state CHECK (newState IN ('Pending','Processing','Shipping','Delivered','Cancelled')),
    CONSTRAINT FK_HISTORY_ORDER FOREIGN KEY (orderID)
        REFERENCES [ORDER](orderID) ON DELETE CASCADE,
    CONSTRAINT FK_HISTORY_EMPLOYEE FOREIGN KEY (employeeID, employeeRole)
        REFERENCES EMPLOYEE(employeeID, role)
);
GO

CREATE TABLE ORDER_DETAILS (
    orderDetailsID INT IDENTITY(1,1) CONSTRAINT PK_ORDER_DETAILS PRIMARY KEY,
    orderID        INT NOT NULL,
    designID       INT NOT NULL,              -- tham chiếu CUSTOM_DESIGN.designID
    quantity       INT NOT NULL,
    basePrice      DECIMAL(18,0) NOT NULL,    -- đơn giá
    total          AS (quantity * basePrice) PERSISTED,   -- thành tiền (thuộc tính dẫn xuất)
    CONSTRAINT CK_DETAILS_quantity CHECK (quantity > 0),
    CONSTRAINT CK_DETAILS_price    CHECK (basePrice >= 0),
    CONSTRAINT FK_DETAILS_ORDER  FOREIGN KEY (orderID)
        REFERENCES [ORDER](orderID) ON DELETE CASCADE,
    CONSTRAINT FK_DETAILS_DESIGN FOREIGN KEY (designID)
        REFERENCES CUSTOM_DESIGN(designID)
);
GO

CREATE TABLE PAYMENT (
    orderID  INT           NOT NULL CONSTRAINT PK_PAYMENT PRIMARY KEY,
    method   NVARCHAR(50)  NOT NULL,
    state    VARCHAR(20)   NOT NULL CONSTRAINT DF_PAYMENT_state DEFAULT 'Pending',
    time     DATETIME2(0)  NULL,
    total    DECIMAL(18,0) NOT NULL,
    CONSTRAINT CK_PAYMENT_state CHECK (state IN ('Pending','Paid','Failed','Refunded')),
    CONSTRAINT CK_PAYMENT_total CHECK (total >= 0),
    CONSTRAINT FK_PAYMENT_ORDER FOREIGN KEY (orderID)
        REFERENCES [ORDER](orderID) ON DELETE CASCADE
);
GO

CREATE TABLE SHIPMENT (
    orderID  INT           NOT NULL CONSTRAINT PK_SHIPMENT PRIMARY KEY,
    method   NVARCHAR(50)  NOT NULL,
    fee      DECIMAL(18,0) NOT NULL CONSTRAINT DF_SHIPMENT_fee DEFAULT 0,
    CONSTRAINT CK_SHIPMENT_fee CHECK (fee >= 0),
    CONSTRAINT FK_SHIPMENT_ORDER FOREIGN KEY (orderID)
        REFERENCES [ORDER](orderID) ON DELETE CASCADE
);
GO

--   ORDER_DETAILS (1) --review-- (0/1) REVIEW  => mỗi dòng chi tiết có tối đa 1 đánh giá
CREATE TABLE REVIEW (
    orderDetailsID INT          NOT NULL CONSTRAINT PK_REVIEW PRIMARY KEY,
    customerID     INT          NOT NULL,      -- khách viết đánh giá
    design         TINYINT      NOT NULL,      -- điểm thiết kế (1-5)
    quality        TINYINT      NOT NULL,      -- điểm chất lượng in (1-5)
    CONSTRAINT CK_REVIEW_design  CHECK (design  BETWEEN 1 AND 5),
    CONSTRAINT CK_REVIEW_quality CHECK (quality BETWEEN 1 AND 5),
    CONSTRAINT FK_REVIEW_DETAILS  FOREIGN KEY (orderDetailsID)
        REFERENCES ORDER_DETAILS(orderDetailsID) ON DELETE CASCADE,
    CONSTRAINT FK_REVIEW_CUSTOMER FOREIGN KEY (customerID)
        REFERENCES CUSTOMER(customerID)
);
GO

-- Phiếu yêu cầu hỗ trợ / phản hồi / khiếu nại (nhân viên chăm sóc khách hàng xử lí)
CREATE TABLE SUPPORT_TICKET (
    ticketID     INT IDENTITY(1,1) CONSTRAINT PK_SUPPORT_TICKET PRIMARY KEY,
    customerID   INT           NOT NULL,
    orderID      INT           NULL,          -- đơn hàng liên quan (nếu có)
    ticketType   VARCHAR(20)   NOT NULL,      -- Support / Complaint / Feedback
    content      NVARCHAR(1000) NOT NULL,
    priority     VARCHAR(10)   NOT NULL CONSTRAINT DF_TICKET_priority DEFAULT 'Normal',
    status       VARCHAR(20)   NOT NULL CONSTRAINT DF_TICKET_status DEFAULT 'Open',
    forwardedTo  VARCHAR(20)   NULL,          -- phiếu chuyển xử lí: Designer / OrderStaff / Admin
    resolution   NVARCHAR(1000) NULL,         -- kết quả hỗ trợ
    createdAt    DATETIME2(0)  NOT NULL CONSTRAINT DF_TICKET_createdAt DEFAULT SYSDATETIME(),
    closedAt     DATETIME2(0)  NULL,
    handlerID    INT           NULL,          -- nhân viên CSKH phụ trách
    handlerRole  VARCHAR(20)   NULL,          -- luôn là 'CustomerCare' khi có handlerID
    CONSTRAINT CK_TICKET_type     CHECK (ticketType IN ('Support','Complaint','Feedback')),
    CONSTRAINT CK_TICKET_priority CHECK (priority IN ('Low','Normal','High')),
    CONSTRAINT CK_TICKET_status   CHECK (status IN ('Open','InProgress','Forwarded','Resolved','Closed')),
    CONSTRAINT CK_TICKET_forward  CHECK (forwardedTo IS NULL OR forwardedTo IN ('Designer','OrderStaff','Admin')),
    CONSTRAINT CK_TICKET_handler  CHECK (
        (handlerID IS NULL AND handlerRole IS NULL) OR
        (handlerID IS NOT NULL AND handlerRole = 'CustomerCare')),
    CONSTRAINT FK_TICKET_CUSTOMER FOREIGN KEY (customerID) REFERENCES CUSTOMER(customerID),
    CONSTRAINT FK_TICKET_ORDER    FOREIGN KEY (orderID)    REFERENCES [ORDER](orderID),
    CONSTRAINT FK_TICKET_HANDLER  FOREIGN KEY (handlerID, handlerRole) REFERENCES EMPLOYEE(employeeID, role)
);
GO

-- Lịch sử hỗ trợ khách hàng (mỗi lần cập nhật phiếu)
CREATE TABLE SUPPORT_TICKET_LOG (
    logID        INT IDENTITY(1,1) CONSTRAINT PK_SUPPORT_TICKET_LOG PRIMARY KEY,
    ticketID     INT            NOT NULL,
    newStatus    VARCHAR(20)    NOT NULL,
    note         NVARCHAR(500)  NULL,
    changedTime  DATETIME2(0)   NOT NULL CONSTRAINT DF_TICKETLOG_time DEFAULT SYSDATETIME(),
    employeeID   INT            NOT NULL,
    employeeRole VARCHAR(20)    NOT NULL CONSTRAINT DF_TICKETLOG_role DEFAULT 'CustomerCare',
    CONSTRAINT CK_TICKETLOG_status CHECK (newStatus IN ('Open','InProgress','Forwarded','Resolved','Closed')),
    CONSTRAINT CK_TICKETLOG_role   CHECK (employeeRole = 'CustomerCare'),
    CONSTRAINT FK_TICKETLOG_TICKET   FOREIGN KEY (ticketID) REFERENCES SUPPORT_TICKET(ticketID) ON DELETE CASCADE,
    CONSTRAINT FK_TICKETLOG_EMPLOYEE FOREIGN KEY (employeeID, employeeRole) REFERENCES EMPLOYEE(employeeID, role)
);
GO


-- Nội dung trao đổi hai chiều giữa khách hàng và nhân viên trên từng phiếu hỗ trợ
CREATE TABLE SUPPORT_TICKET_MESSAGE (
    messageID   INT IDENTITY(1,1) CONSTRAINT PK_SUPPORT_TICKET_MESSAGE PRIMARY KEY,
    ticketID    INT            NOT NULL,
    senderType  NVARCHAR(20)   NOT NULL,  -- Customer / Employee / Admin
    senderID    INT            NOT NULL,  -- customerID, employeeID hoặc adminID tùy senderType
    message     NVARCHAR(2000) NOT NULL,
    createdAt   DATETIME2(0)   NOT NULL CONSTRAINT DF_SUPPORT_TICKET_MESSAGE_createdAt DEFAULT SYSDATETIME(),
    CONSTRAINT CK_SUPPORT_TICKET_MESSAGE_senderType
        CHECK (senderType IN (N'Customer', N'Employee', N'Admin')),
    CONSTRAINT CK_SUPPORT_TICKET_MESSAGE_message
        CHECK (LEN(LTRIM(RTRIM(message))) > 0),
    CONSTRAINT FK_SUPPORT_TICKET_MESSAGE_TICKET
        FOREIGN KEY (ticketID) REFERENCES SUPPORT_TICKET(ticketID)
);
GO

IF OBJECT_ID('SEPAY_TRANSACTION') IS NULL
CREATE TABLE SEPAY_TRANSACTION (
    sepayID BIGINT PRIMARY KEY,
    orderID INT NOT NULL,
    amount DECIMAL(18,2) NOT NULL
);

IF COL_LENGTH('TEMPLATE', 'approvalStatus') IS NULL
    ALTER TABLE TEMPLATE ADD approvalStatus NVARCHAR(10) NOT NULL
        CONSTRAINT DF_TEMPLATE_approvalStatus DEFAULT 'Approved'
        CONSTRAINT CK_TEMPLATE_approvalStatus CHECK (approvalStatus IN ('Pending', 'Approved', 'Rejected'));
GO
IF COL_LENGTH('TEMPLATE', 'rejectNote') IS NULL
    ALTER TABLE TEMPLATE ADD rejectNote NVARCHAR(500) NULL;
GO
IF COL_LENGTH('REVIEW', 'comment') IS NULL
    ALTER TABLE REVIEW ADD comment NVARCHAR(500) NULL;
GO
IF COL_LENGTH('REVIEW', 'createdAt') IS NULL
    ALTER TABLE REVIEW ADD createdAt DATETIME2 NULL
        CONSTRAINT DF_REVIEW_createdAt DEFAULT SYSDATETIME();
GO

IF OBJECT_ID('PHONE_OTP', 'U') IS NULL
    CREATE TABLE PHONE_OTP (
        token NVARCHAR(64) NOT NULL PRIMARY KEY,
        phone NVARCHAR(15) NOT NULL,
        ip NVARCHAR(45) NOT NULL,
        codeHash CHAR(64) NOT NULL,
        payload NVARCHAR(MAX) NOT NULL,
        attempts INT NOT NULL DEFAULT 0,
        sends INT NOT NULL DEFAULT 1,
        sentAt DATETIME2 NOT NULL DEFAULT SYSDATETIME(),
        expiresAt DATETIME2 NOT NULL
    );
GO
IF COL_LENGTH('ORDER', 'receiverPhone') IS NULL
    ALTER TABLE [ORDER] ADD receiverPhone NVARCHAR(15) NULL;
GO

CREATE INDEX IX_TEMPLATE_product        ON TEMPLATE(productID);
CREATE INDEX IX_CUSTOM_DESIGN_template  ON CUSTOM_DESIGN(templateID);
CREATE INDEX IX_CUSTOM_DESIGN_customer  ON CUSTOM_DESIGN(customerID);
CREATE INDEX IX_ORDER_customer          ON [ORDER](customerID);
CREATE INDEX IX_ORDER_state             ON [ORDER](state);
CREATE INDEX IX_HISTORY_order           ON ORDER_STATUS_HISTORY(orderID);
CREATE INDEX IX_HISTORY_employee        ON ORDER_STATUS_HISTORY(employeeID);
CREATE INDEX IX_DETAILS_order           ON ORDER_DETAILS(orderID);
CREATE INDEX IX_DETAILS_design          ON ORDER_DETAILS(designID);
CREATE INDEX IX_REVIEW_customer         ON REVIEW(customerID);
CREATE INDEX IX_TEMPLATE_designer       ON TEMPLATE(designerID);
CREATE INDEX IX_ACCOUNT_role            ON ACCOUNT(role);
CREATE INDEX IX_TICKET_customer         ON SUPPORT_TICKET(customerID);
CREATE INDEX IX_TICKET_order            ON SUPPORT_TICKET(orderID);
CREATE INDEX IX_TICKET_status           ON SUPPORT_TICKET(status);
CREATE INDEX IX_TICKET_handler          ON SUPPORT_TICKET(handlerID);
CREATE INDEX IX_TICKETLOG_ticket        ON SUPPORT_TICKET_LOG(ticketID);
CREATE INDEX IX_TICKET_MESSAGE_ticket_created
    ON SUPPORT_TICKET_MESSAGE(ticketID, createdAt, messageID);
GO